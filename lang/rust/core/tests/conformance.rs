//! Every case of `shared/vectors/canonical_encoding_v3.json`, and the value commitments of `merkle_v3.json`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    reason = "tests fail by panicking, and run with std"
)]

mod common;

use std::collections::BTreeMap;

use common::{bytes, load};
use dilf4s_core::built::{Step, build};
use dilf4s_core::codec::{Any, Codec, TextMapOf, ToCborError, U64In};
use dilf4s_core::commitment::{value_commitment, value_commitment_into, value_commitment_within};
use dilf4s_core::generated::canonical_vectors::{
    CanonicalJsonCase, CanonicalLimitEncodeRefusal, CanonicalLimitEncoding, CanonicalLimitOutcome,
    CanonicalLimitRenderRefusal, CanonicalTypedMapOutcome, CanonicalTypedMapRefusal, CanonicalTypedMapRow,
    CanonicalVectors, HashOutcome,
};
use dilf4s_core::generated::codec_errors::{CanonicalErrorKind, EncodeError};
use dilf4s_core::generated::merkle_vectors::{MerkleCommitmentOutcome, MerkleCommitmentRefusal, MerkleVectors};
use dilf4s_core::generated::versioned_trie::STATE_KEY;
use dilf4s_core::generated::versioned_trie_vectors::{VersionedTrieVectors, VtSchemaOutcome, VtSchemaRefusal};
use dilf4s_core::hash::{
    Digest, DomainTag, ExpansionRefusal, HashAlgorithm, HashError, HashErrorKind, Hasher, Sha256, TaggedHash,
};
use dilf4s_core::{cbor, hex, json};

/// A case that does not hold: the case, the check, and what was expected and found, kept as values until the run's
/// report renders them.
struct Miss {
    /// The row, by its input.
    case: String,
    /// What was compared.
    check: &'static str,
    /// What the row says.
    expected: Box<dyn core::fmt::Debug>,
    /// What the SDK gave.
    actual: Box<dyn core::fmt::Debug>,
}

/// The report's rendering of a miss: presentation only.
impl core::fmt::Display for Miss {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}: expected {:?}, got {:?}", self.case, self.check, self.expected, self.actual)
    }
}

fn miss(
    case: impl Into<String>,
    check: &'static str,
    expected: impl core::fmt::Debug + 'static,
    actual: impl core::fmt::Debug + 'static,
) -> Miss {
    Miss { case: case.into(), check, expected: Box::new(expected), actual: Box::new(actual) }
}

/// A refusal as a row records it: the whole error (conformance.md section 2), the same value in every SDK.
fn refused<E: PartialEq + Clone + core::fmt::Debug + 'static>(
    case: &str,
    expected: &E,
    actual: Option<&E>,
) -> Result<(), Miss> {
    if actual == Some(expected) { Ok(()) } else { Err(miss(case, "refusal", expected.clone(), actual.cloned())) }
}

/// Checks every case, collecting failures so one run reports all of them; returns the number of cases.
fn run<T>(cases: &[T], check: impl Fn(&T) -> Result<(), Miss>) -> usize {
    let failures: Vec<Miss> = cases.iter().filter_map(|c| check(c).err()).collect();
    let report: Vec<String> = failures.iter().map(ToString::to_string).collect();
    assert!(failures.is_empty(), "{} of {} cases failed:\n{}", failures.len(), cases.len(), report.join("\n"));
    cases.len()
}

/// The content hash the old way, as the oracle of the streamed one: the whole encoding built, then hashed.
fn buffered(algorithm: HashAlgorithm, tag: &DomainTag, value: &dilf4s_core::Value) -> Vec<u8> {
    algorithm.tagged_hash(tag, &cbor::encode(value).unwrap())
}

fn same(what: &'static str, case: &str, expected: &str, actual: &str) -> Result<(), Miss> {
    if expected == actual { Ok(()) } else { Err(miss(case, what, String::from(expected), String::from(actual))) }
}

fn vectors() -> (CanonicalVectors, DomainTag, HashAlgorithm) {
    let v: CanonicalVectors = load("canonical_encoding_v3.json");
    let tag = DomainTag::new(&v.content_hash_tag).expect("content hash tag");
    let algorithm = HashAlgorithm::from_name(&v.content_hash_algorithm).expect("content hash algorithm");
    (v, tag, algorithm)
}

#[test]
fn json_cases() {
    let (v, tag, algorithm) = vectors();
    let n = run(&v.json, |case| match case {
        CanonicalJsonCase::CanonicalJsonAccepted(c) => {
            let value = json::parse(&c.json).map_err(|e| miss(&c.json, "parses", "a value", e))?;
            same("cbor", &c.json, &c.cbor, &hex::encode(&cbor::encode(&value).unwrap()))?;
            same(
                "content hash",
                &c.json,
                &c.content_hash,
                &hex::encode(&algorithm.content_hash(&tag, &value).unwrap()),
            )?;
            same("buffered content hash", &c.json, &c.content_hash, &hex::encode(&buffered(algorithm, &tag, &value)))?;
            same(
                "render",
                &c.json,
                &c.render,
                &json::render_within(&value, usize::MAX).map_err(|e| miss(&c.json, "renders", "a rendering", e))?,
            )?;
            let decoded = cbor::decode(&bytes(&c.cbor)).map_err(|e| miss(&c.json, "CBOR decodes", "a value", e))?;
            same("decode then encode", &c.json, &c.cbor, &hex::encode(&cbor::encode(&decoded).unwrap()))
        }
        CanonicalJsonCase::CanonicalJsonRejected(c) => refused(&c.json, &c.error, json::parse(&c.json).err().as_ref()),
    });
    let rejected = v.json.iter().filter(|c| matches!(c, CanonicalJsonCase::CanonicalJsonRejected(_))).count();
    assert_eq!((n, rejected), (138, 67), "JSON rows, and the refused ones");
    eprintln!("json: {n} cases");
}

#[test]
fn model_cases() {
    let (v, tag, algorithm) = vectors();
    let n = run(&v.model, |c| {
        let value = cbor::decode(&bytes(&c.cbor)).map_err(|e| miss(&c.value, "CBOR decodes", "a value", e))?;
        same("cbor", &c.value, &c.cbor, &hex::encode(&cbor::encode(&value).unwrap()))?;
        same("content hash", &c.value, &c.content_hash, &hex::encode(&algorithm.content_hash(&tag, &value).unwrap()))?;
        same("buffered content hash", &c.value, &c.content_hash, &hex::encode(&buffered(algorithm, &tag, &value)))
    });
    eprintln!("model: {n} cases");
}

#[test]
fn render_rejections() {
    let (v, _, _) = vectors();
    let n = run(&v.render_rejections, |c| {
        let value = cbor::decode(&bytes(&c.cbor)).map_err(|e| miss(&c.cbor, "CBOR decodes", "a value", e))?;
        refused(&c.cbor, &c.error, json::render_within(&value, usize::MAX).err().as_ref())
    });
    assert_eq!(n, 3, "render refusals");
    eprintln!("renderRejections: {n} cases");
}

/// A limit row's value: its leaf, then each wrap, built with shared parts (a value past the ceiling is a few nodes).
fn limit_value(name: &str, leaf: &str, wraps: Option<&[(String, u64)]>) -> Result<dilf4s_core::Value, Miss> {
    let templates: Vec<(Vec<u8>, u64)> = wraps.unwrap_or_default().iter().map(|(t, n)| (bytes(t), *n)).collect();
    let steps: Vec<Step<'_>> = templates.iter().map(|(t, n)| Step::Wrap { template: t, times: *n }).collect();
    build(&bytes(leaf), &steps).map_err(|e| miss(name, "builds", "a value", e))
}

/// A limit row's outcome under an encoder: accepted with its output, or its whole refusal.
fn encoded(r: Result<Vec<u8>, cbor::TooLarge>) -> (CanonicalLimitOutcome, Option<String>) {
    match r {
        Ok(b) => (CanonicalLimitOutcome::Accepted, Some(hex::encode(&b))),
        Err(e) => (
            CanonicalLimitOutcome::CanonicalLimitEncodeRefusal(CanonicalLimitEncodeRefusal {
                encode_error: EncodeError::from(e),
            }),
            None,
        ),
    }
}

/// The budgeted calls (canonical-encoding.md sections 2, 3 and 4): `encode_within`, `render_within` or
/// `content_hash_within` of each value at each row's limit gives the row's outcome, its whole refusal, and the row's
/// output exactly when it is accepted; where the limit is past the ceiling, so does the form without a limit. CBOR
/// length measurement must give the exact same refusal or the accepted output's length.
#[test]
fn limits() {
    let (v, tag, algorithm) = vectors();
    let count = |e: CanonicalLimitEncoding| v.limits.iter().filter(|c| c.encoding == e).count();
    assert_eq!(
        (
            count(CanonicalLimitEncoding::Cbor),
            count(CanonicalLimitEncoding::Json),
            count(CanonicalLimitEncoding::ContentHash)
        ),
        (11, 12, 5),
        "CBOR, JSON and content hash rows"
    );
    let n = run(&v.limits, |c| {
        let wraps: Option<Vec<(String, u64)>> =
            c.steps.as_ref().map(|s| s.iter().map(|w| (w.template.clone(), w.times)).collect());
        let value = limit_value(&c.name, &c.value, wraps.as_deref())?;
        // a limit past usize (a 32-bit host's) is past the ceiling, which it is then applied as
        let max = usize::try_from(c.max_bytes).unwrap_or(usize::MAX);
        let past = max >= cbor::MAX_ENCODED_BYTES;
        let (result, unbudgeted) = match c.encoding {
            CanonicalLimitEncoding::Cbor => {
                let encoded_within = cbor::encode_within(&value, max);
                let measured = cbor::encoded_len_within(&value, max);
                let expected = encoded_within.as_ref().map(Vec::len).map_err(|e| *e);
                if measured != expected {
                    return Err(miss(&c.name, "measured length", expected, measured));
                }
                (encoded(encoded_within), past.then(|| encoded(cbor::encode(&value))))
            }
            CanonicalLimitEncoding::ContentHash => (
                encoded(algorithm.content_hash_within(&tag, &value, max)),
                past.then(|| encoded(algorithm.content_hash(&tag, &value))),
            ),
            CanonicalLimitEncoding::Json => {
                let rendered = |r: Result<String, json::RenderError>| match r {
                    Ok(text) => (CanonicalLimitOutcome::Accepted, Some(text)),
                    Err(render_error) => (
                        CanonicalLimitOutcome::CanonicalLimitRenderRefusal(CanonicalLimitRenderRefusal {
                            render_error,
                        }),
                        None,
                    ),
                };
                // Rust renders only within a limit: there is no form without one to compare
                (rendered(json::render_within(&value, max)), None)
            }
        };
        let expected = (c.outcome.clone(), c.output.clone());
        if result != expected {
            return Err(miss(&c.name, "outcome and output", expected, result));
        }
        match unbudgeted {
            Some(u) if u != expected => Err(miss(&c.name, "the form without a limit", expected, u)),
            _ => Ok(()),
        }
    });
    assert_eq!(n, 28, "limits cases");
    eprintln!("limits: {n} cases");
}

/// A typed encoder's text-keyed map's outcome and output, as a row records them: the refusal whole, or the encoding.
fn typed_map_outcome(
    name: &str,
    result: Result<dilf4s_core::Value, ToCborError>,
) -> Result<(CanonicalTypedMapOutcome, Option<String>), Miss> {
    Ok(match result {
        Ok(value) => (
            CanonicalTypedMapOutcome::Accepted,
            Some(hex::encode(&cbor::encode(&value).map_err(|e| miss(name, "encodes", "an encoding", e))?)),
        ),
        Err(ToCborError::Canonical(error)) => {
            (CanonicalTypedMapOutcome::CanonicalTypedMapRefusal(CanonicalTypedMapRefusal { error }), None)
        }
        Err(ToCborError::TooLarge(e)) => (
            CanonicalTypedMapOutcome::CanonicalLimitEncodeRefusal(CanonicalLimitEncodeRefusal {
                encode_error: EncodeError::from(e),
            }),
            None,
        ),
    })
}

/// A typed encoder's text-keyed map (canonical-encoding.md section 2), of integers in 0..0 or of maps of nulls: each
/// row's entries, in `BTreeMap`s, which keep their keys in code-point order whatever order the row gives them in,
/// encoded within the row's budget, give the row's outcome, the refusal of a map's count as it opens or the first
/// refusal in the canonical order of the encoded keys, whole, or its encoding exactly.
#[test]
fn typed_maps() {
    let (v, _, _) = vectors();
    let zeros = TextMapOf(U64In { lo: 0, hi: 0 });
    let null_maps = TextMapOf(TextMapOf(Any));
    let n = run(&v.typed_maps, |row| match row {
        CanonicalTypedMapRow::CanonicalTypedMapCase(c) => {
            let map: BTreeMap<String, u64> = c.entries.iter().map(|e| (e.key.clone(), e.value)).collect();
            if map.len() != c.entries.len() {
                return Err(miss(&c.name, "distinct keys", c.entries.len(), map.len()));
            }
            let result = typed_map_outcome(&c.name, zeros.encode_within(&map, c.budget))?;
            let expected = (c.outcome.clone(), c.output.clone());
            if result == expected { Ok(()) } else { Err(miss(&c.name, "outcome and output", expected, result)) }
        }
        CanonicalTypedMapRow::CanonicalTypedNullMapsCase(c) => {
            let mut maps: BTreeMap<String, BTreeMap<String, dilf4s_core::Value>> = BTreeMap::new();
            for m in &c.maps {
                let mut inner = BTreeMap::new();
                for t in &m.nulls {
                    let times = usize::try_from(t.times).map_err(|e| miss(&c.name, "a key's length", t.times, e))?;
                    inner.insert(t.text.repeat(times), dilf4s_core::Value::Null);
                }
                if inner.len() != m.nulls.len() {
                    return Err(miss(&c.name, "distinct inner keys", m.nulls.len(), inner.len()));
                }
                maps.insert(m.key.clone(), inner);
            }
            if maps.len() != c.maps.len() {
                return Err(miss(&c.name, "distinct keys", c.maps.len(), maps.len()));
            }
            let result = typed_map_outcome(&c.name, null_maps.encode_within(&maps, c.budget))?;
            let expected = (c.outcome.clone(), c.output.clone());
            if result == expected { Ok(()) } else { Err(miss(&c.name, "outcome and output", expected, result)) }
        }
    });
    let kinds = v.typed_maps.iter().fold((0, 0, 0), |(integers, nulls, accepted), row| {
        let (outcome, is_null) = match row {
            CanonicalTypedMapRow::CanonicalTypedMapCase(c) => (&c.outcome, false),
            CanonicalTypedMapRow::CanonicalTypedNullMapsCase(c) => (&c.outcome, true),
        };
        (
            integers + usize::from(!is_null),
            nulls + usize::from(is_null),
            accepted + usize::from(*outcome == CanonicalTypedMapOutcome::Accepted),
        )
    });
    assert_eq!(
        (n, kinds),
        (14, (11, 3, 2)),
        "typed map rows, and of them the maps of integers, the maps of nulls and those accepted"
    );
    eprintln!("typedMaps: {n} cases");
}

#[test]
fn cbor_rejections() {
    let (v, _, _) = vectors();
    let n = run(&v.cbor_rejections, |c| refused(&c.cbor, &c.error, cbor::decode(&bytes(&c.cbor)).err().as_ref()));
    assert_eq!(n, 80, "CBOR refusals");
    eprintln!("cborRejections: {n} cases");
}

/// The coverage gate (conformance.md section 6) for `CanonicalError`: every kind of the schema's `canonical-error-kind`
/// has a row. The SDK's error is generated from the same schema (`codec-errors.cddl`), so its kinds are these.
#[test]
fn every_canonical_error_kind_has_a_row() {
    let (v, _, _) = vectors();
    let vt: VersionedTrieVectors = load("versioned_trie_v3.json");
    let json = v.json.iter().filter_map(|c| match c {
        CanonicalJsonCase::CanonicalJsonRejected(r) => Some(r.error.kind()),
        CanonicalJsonCase::CanonicalJsonAccepted(_) => None,
    });
    let typed = vt.state_keys.iter().filter_map(|c| match &c.schema {
        VtSchemaOutcome::VtSchemaRefusal(VtSchemaRefusal { error }) => Some(error.kind()),
        VtSchemaOutcome::Accepted => None,
    });
    let rendered = v.render_rejections.iter().filter_map(|c| match &c.error {
        json::RenderError::Canonical { cause } => Some(cause.kind()),
        json::RenderError::TooLarge { .. } => None,
    });
    let pinned: Vec<CanonicalErrorKind> =
        json.chain(rendered).chain(v.cbor_rejections.iter().map(|c| c.error.kind())).chain(typed).collect();
    for kind in CanonicalErrorKind::ALL {
        assert!(pinned.contains(&kind), "no row pins {kind:?}");
    }
}

#[test]
fn tagged_hashes() {
    let (v, _, _) = vectors();
    let n = run(&v.tagged_hash, |c| {
        let algorithm =
            HashAlgorithm::from_name(&c.algorithm).map_err(|e| miss(&c.algorithm, "algorithm", "a name", e))?;
        let tag = DomainTag::new(&c.tag).map_err(|e| miss(&c.tag, "domain tag", "a tag", e))?;
        let case = format!("{} {}", c.algorithm, c.message);
        same("tagged hash", &case, &c.digest, &hex::encode(&algorithm.tagged_hash(&tag, &bytes(&c.message))))
    });
    eprintln!("taggedHash: {n} cases");
}

#[test]
fn digests() {
    let (v, _, _) = vectors();
    let n = run(&v.digests, |c| {
        let algorithm =
            HashAlgorithm::from_name(&c.algorithm).map_err(|e| miss(&c.algorithm, "algorithm", "a name", e))?;
        same(
            "digest",
            &format!("{} {}", c.algorithm, c.message),
            &c.digest,
            &hex::encode(&algorithm.digest(&bytes(&c.message))),
        )
    });
    eprintln!("digests: {n} cases");
}

/// A hash call's outcome as a row records it: "accepted", or the refusal's kind (total: every kind of the generated
/// family is a kind of the schema's), with its normative `offset` (`InvalidHex`) or `refusal` (`InvalidExpansion`).
fn hash_outcome<T>(r: &Result<T, HashError>) -> (HashOutcome, Option<u64>, Option<ExpansionRefusal>) {
    match r {
        Ok(_) => (HashOutcome::Accepted, None, None),
        Err(e) => (
            HashOutcome::HashErrorKind(e.kind()),
            match e {
                HashError::InvalidHex { offset } => Some(*offset),
                _ => None,
            },
            match e {
                HashError::InvalidExpansion { refusal, .. } => Some(*refusal),
                _ => None,
            },
        ),
    }
}

fn same_outcome<T>(
    case: &str,
    expected: (&HashOutcome, Option<u64>, Option<&ExpansionRefusal>),
    actual: &Result<T, HashError>,
) -> Result<(), Miss> {
    let (kind, offset, refusal) = hash_outcome(actual);
    if (&kind, offset, refusal.as_ref()) == expected {
        Ok(())
    } else {
        Err(miss(case, "outcome", (*expected.0, expected.1, expected.2.copied()), (kind, offset, refusal)))
    }
}

#[test]
fn domain_tags() {
    let (v, _, _) = vectors();
    let n = run(&v.domain_tags, |c| {
        same_outcome(&format!("{:?}", c.tag), (&c.outcome, None, None), &DomainTag::new(&c.tag))
    });
    eprintln!("domainTags: {n} cases");
}

#[test]
fn algorithms() {
    let (v, _, _) = vectors();
    let n = run(&v.algorithms, |c| {
        let r = HashAlgorithm::from_name(&c.name);
        same_outcome(&format!("{:?}", c.name), (&c.outcome, None, None), &r)?;
        r.map_or(Ok(()), |a| same("name", &c.name, &c.name, a.name()))
    });
    eprintln!("algorithms: {n} cases");
}

#[test]
fn digest_hex() {
    let (v, _, _) = vectors();
    let n = run(&v.digest_hex, |c| {
        let algorithm =
            HashAlgorithm::from_name(&c.algorithm).map_err(|e| miss(&c.algorithm, "algorithm", "a name", e))?;
        let case = format!("{} {:?}", c.algorithm, c.hex);
        let r = algorithm.digest_from_hex(&c.hex);
        same_outcome(&case, (&c.outcome, c.offset, None), &r)?;
        r.map_or(Ok(()), |d| {
            let lower = c.hex.strip_prefix("0x").unwrap_or(&c.hex).to_ascii_lowercase();
            same("bytes", &case, &lower, &hex::encode(&d))
        })
    });
    eprintln!("digestHex: {n} cases");
}

/// The typed form agrees with the run-time one on every row of its algorithm.
#[test]
fn typed_digest_hex() {
    let (v, _, _) = vectors();
    let rows: Vec<_> = v.digest_hex.iter().filter(|c| c.algorithm == Sha256::NAME).collect();
    let n = run(&rows, |c| {
        let typed = Digest::<Sha256>::from_hex(&c.hex).map(|d| d.as_bytes().to_vec());
        let dynamic = HashAlgorithm::Sha256.digest_from_hex(&c.hex);
        if typed == dynamic { Ok(()) } else { Err(miss(&c.hex, "typed and run-time digests", dynamic, typed)) }
    });
    assert_eq!(n, 33, "SHA-256 rows");
}

#[test]
fn expansions() {
    let (v, _, _) = vectors();
    let n = run(&v.expansions, |c| {
        let algorithm =
            HashAlgorithm::from_name(&c.algorithm).map_err(|e| miss(&c.algorithm, "algorithm", "a name", e))?;
        let case = format!("{} dst {} length {}", c.algorithm, c.dst, c.length);
        // a length past usize is past every limit, so it is refused as such
        let length = usize::try_from(c.length).unwrap_or(usize::MAX);
        let r = algorithm.expand_message_xmd(&[&bytes(&c.message)], &bytes(&c.dst), length);
        same_outcome(&case, (&c.outcome, None, c.refusal.as_ref()), &r)?;
        match (&r, &c.output) {
            (Ok(out), Some(expected)) => same("output", &case, expected, &hex::encode(out)),
            (Err(_), None) => Ok(()),
            _ => Err(miss(&case, "an output exactly when accepted", c.output.clone(), r.clone())),
        }
    });
    eprintln!("expansions: {n} cases");
}

/// The coverage gate (conformance.md section 6) for the hash family: every kind of the generated `HashErrorKind` has a
/// row, in whichever section reaches it, and the expansion refusals each have one.
#[test]
fn every_hash_error_kind_has_a_row() {
    let (v, _, _) = vectors();
    let pinned: Vec<&HashOutcome> = v
        .domain_tags
        .iter()
        .map(|c| &c.outcome)
        .chain(v.algorithms.iter().map(|c| &c.outcome))
        .chain(v.digest_hex.iter().map(|c| &c.outcome))
        .chain(v.expansions.iter().map(|c| &c.outcome))
        .collect();
    for kind in HashErrorKind::ALL {
        assert!(pinned.contains(&&HashOutcome::HashErrorKind(kind)), "no row pins {kind:?}");
    }
    for refusal in ExpansionRefusal::ALL {
        assert!(v.expansions.iter().any(|c| c.refusal.as_ref() == Some(&refusal)), "no row pins {refusal:?}");
    }
}

/// The decoder's refusal of a key the row's encoder refuses: the encoder's reason, at the root; `None` for a refusal
/// no decoder gives.
fn decoded_outcome(schema: &VtSchemaOutcome) -> Option<Result<(), dilf4s_core::DecodeFailure>> {
    use dilf4s_core::generated::codec_errors::{CanonicalError, DecodeReason, SchemaReason};
    let at_root = |reason| Some(Err(dilf4s_core::DecodeFailure { path: Vec::new(), reason }));
    match schema {
        VtSchemaOutcome::Accepted => Some(Ok(())),
        VtSchemaOutcome::VtSchemaRefusal(VtSchemaRefusal { error: CanonicalError::TypeMismatch { reason } }) => {
            match reason {
                SchemaReason::TextLength { actual, lower, upper } => {
                    at_root(DecodeReason::TextLength { actual: *actual, lower: *lower, upper: *upper })
                }
                SchemaReason::PatternMismatch { pattern, actual } => {
                    at_root(DecodeReason::PatternMismatch { pattern: *pattern, actual: actual.clone() })
                }
                _ => None,
            }
        }
        VtSchemaOutcome::VtSchemaRefusal(_) => None,
    }
}

#[test]
fn state_keys() {
    let vt: VersionedTrieVectors = load("versioned_trie_v3.json");
    let n = run(&vt.state_keys, |c| {
        let decoded = STATE_KEY.decode(&dilf4s_core::Value::text(c.key.clone())).map(|_| ());
        let encoded = match STATE_KEY.encode(&c.key) {
            Ok(_) => VtSchemaOutcome::Accepted,
            Err(ToCborError::Canonical(error)) => VtSchemaOutcome::VtSchemaRefusal(VtSchemaRefusal { error }),
            Err(ToCborError::TooLarge(t)) => panic!("a state key is within the default budget: {t}"),
        };
        if decoded_outcome(&c.schema) == Some(decoded.clone()) && encoded == c.schema {
            Ok(())
        } else {
            Err(miss(&c.key, "schema outcome, and whether it decodes", c.schema.clone(), (decoded, encoded)))
        }
    });
    let refused = vt.state_keys.iter().filter(|c| c.schema != VtSchemaOutcome::Accepted).count();
    assert_eq!((n, refused), (34, 23), "state keys, and the schema's refusals");
    eprintln!("stateKeys: {n} cases");
}

#[test]
fn value_commitments() {
    let m: MerkleVectors = load("merkle_v3.json");
    let leaf = DomainTag::new("dilf4s/merkle/leaf/v1").expect("leaf tag");
    let n = run(&m.value_commitments, |c| {
        let value = cbor::decode(&bytes(&c.cbor)).map_err(|e| miss(&c.cbor, "CBOR decodes", "a value", e))?;
        let commitment = value_commitment(&value).map_err(|e| miss(&c.cbor, "commits", "a commitment", e))?;
        same("commitment", &c.cbor, &c.commitment, &hex::encode(&commitment))?;
        same("leaf hash", &c.cbor, &c.leaf_hash, &hex::encode(&HashAlgorithm::Sha256.tagged_hash(&leaf, &commitment)))?;
        let mut streamed = TaggedHash::<Sha256>::new(leaf.clone()).start();
        value_commitment_into(&mut streamed, &value).map_err(|e| miss(&c.cbor, "streams", "a commitment", e))?;
        same("streamed leaf hash", &c.cbor, &c.leaf_hash, &hex::encode(streamed.finish().as_bytes()))
    });
    eprintln!("valueCommitments: {n} cases");
    // the commitment within a limit (merkle.md section 2): its tag and a byte string's raw bytes, or any other value's
    // encoding, counted; where the limit is past the ceiling, the commitment without a limit gives the same outcome
    let limited = run(&m.commitment_limits, |c| {
        let wraps: Option<Vec<(String, u64)>> =
            c.steps.as_ref().map(|s| s.iter().map(|w| (w.template.clone(), w.times)).collect());
        let value = limit_value(&c.name, &c.value, wraps.as_deref())?;
        // a limit past usize (a 32-bit host's) is past the ceiling, which it is then applied as
        let max = usize::try_from(c.max_bytes).unwrap_or(usize::MAX);
        let outcome = |r: Result<Vec<u8>, cbor::TooLarge>| match r {
            Ok(b) => (MerkleCommitmentOutcome::Accepted, Some(hex::encode(&b))),
            Err(e) => (
                MerkleCommitmentOutcome::MerkleCommitmentRefusal(MerkleCommitmentRefusal {
                    encode_error: EncodeError::from(e),
                }),
                None,
            ),
        };
        let expected = (c.outcome.clone(), c.commitment.clone());
        let within = outcome(value_commitment_within(&value, max));
        if within != expected {
            return Err(miss(&c.name, "outcome and commitment", expected, within));
        }
        let whole = (max >= cbor::MAX_ENCODED_BYTES).then(|| outcome(value_commitment(&value)));
        match whole {
            Some(u) if u != expected => Err(miss(&c.name, "the commitment without a limit", expected, u)),
            _ => Ok(()),
        }
    });
    assert_eq!(limited, 8, "commitmentLimits cases");
}
