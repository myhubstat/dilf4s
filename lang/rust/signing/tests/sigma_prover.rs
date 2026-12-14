//! The sigma prover (`docs/specs/sigma.md` section 7) against the reference's proofs: every valid proof of
//! `shared/vectors/sigma_dilf4s_v2.json` reproduced byte for byte from its seed, the refusal of every
//! `sigma_refusals_v3.json` row whose proposition the prover refuses, and the reference's recorded proofs of wide
//! thresholds. Every proof the prover makes is checked by the verifier.

#![cfg(feature = "sign")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    clippy::as_conversions,
    reason = "tests fail by panicking, and run with std"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;
mod sigma_form;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use common::{bytes, load};
use dilf4s_core::Value;
use dilf4s_core::generated::sigma_dilf4s_vectors::SigmaDilf4sVectors;
use dilf4s_core::generated::sigma_refusal_vectors::{SigmaFailure, SigmaOutcome, SigmaRefusalVectors};
use dilf4s_core::generated::sigma_vectors::SigmaKind;
use dilf4s_core::hash::{Hasher as _, Sha256};
use dilf4s_signing::error::{SigmaPropositionReason, SigmaPropositionType};
use dilf4s_signing::sigma::{self, Proposition, ProveError};
use dilf4s_signing::{SigmaError, SigmaErrorKind, SigmaProverError};
use k256::elliptic_curve::bigint::Encoding as _;
use k256::elliptic_curve::sec1::ToEncodedPoint as _;
use k256::{ProjectivePoint, Scalar, U256};
use sigma_form::{hex0x, to_value};

/// The seed of a case of `sigma_dilf4s_v2.json` (the reference's `SigmaVectors.seed`): its name, after a prefix.
fn seed(name: &str) -> Vec<u8> {
    format!("dilf4s sigma vector: {name}").into_bytes()
}

/// `w·G`, compressed.
fn key(w: u64) -> Vec<u8> {
    (ProjectivePoint::GENERATOR * Scalar::from(w)).to_affine().to_encoded_point(true).as_bytes().to_vec()
}

fn dlog(w: u64) -> Proposition {
    Proposition::dlog(&key(w)).unwrap()
}

/// A secret as the smallest big-endian bytes of its value: the prover reads a secret of any length.
fn secret(w: u64) -> Vec<u8> {
    let b = w.to_be_bytes();
    b[b.iter().position(|x| *x != 0).unwrap_or(7)..].to_vec()
}

/// The proposition's proof from `secrets` under `seed`, which the verifier accepts for `message` and no other.
fn proved(p: &Proposition, secrets: &[Vec<u8>], message: &[u8], seed: &[u8]) -> Vec<u8> {
    let proof = sigma::prove_with_seed(p, secrets, message, seed).unwrap();
    assert_eq!(proof.len(), p.proof_length(), "the proof's length");
    assert_eq!(sigma::verify(p, &proof, message), Ok(true), "the verifier accepts the proof");
    assert_eq!(sigma::verify(p, &proof, &[message, &[0]].concat()), Ok(false), "for its message only");
    proof
}

// ---- the reference's proofs

/// The 20 cases whose proofs the reference made (`SigmaProofsGen`), each from the seed its name gives.
const VALID: [&str; 20] = [
    "dlog",
    "dhtuple",
    "and of two",
    "and of one",
    "ring of two, the first signs",
    "ring of three, the middle signs",
    "ring of three, the last signs",
    "or of one",
    "2-of-3, the first two",
    "2-of-3, the outer two",
    "1-of-2 threshold",
    "2-of-2 threshold",
    "3-of-5",
    "and with or",
    "or with and",
    "or of a threshold and a key",
    "threshold over connectives and a DH tuple",
    "ZeroJoin half-mix, Bob spends",
    "ZeroJoin full-mix, Alice spends",
    "ZeroJoin full-mix, Bob spends",
];

/// Every valid case of `sigma_dilf4s_v2.json` proved again, byte for byte, through both entry points. The other 100
/// cases are its five tamperings of each (verifier cases the prover has no part in): each holds its valid case's
/// proposition and secrets, and its message but for `other-message`, whose message the prover's proof verifies for.
#[test]
fn every_valid_proof_of_sigma_dilf4s_v2_is_reproduced_from_its_seed() {
    let v: SigmaDilf4sVectors = load("sigma_dilf4s_v2.json");
    assert_eq!(v.cases.len(), 120, "cases");
    let valid: BTreeMap<&str, _> =
        v.cases.iter().filter(|c| c.kind == SigmaKind::Valid).map(|c| (c.name.as_str(), c)).collect();
    assert_eq!(valid.keys().copied().collect::<BTreeSet<_>>(), BTreeSet::from(VALID), "the valid cases, by name");
    for (name, c) in &valid {
        let form = to_value(&c.proposition);
        let p = Proposition::from_value(&form).unwrap();
        let secrets: Vec<Vec<u8>> = c.secrets.iter().map(|s| hex0x(s)).collect();
        let (message, expected) = (hex0x(&c.message), hex0x(&c.proof));
        assert_eq!(proved(&p, &secrets, &message, &seed(name)), expected, "{name}");
        assert_eq!(
            sigma::prove_value_with_seed(&form, &secrets, &message, &seed(name)).as_ref(),
            Ok(&expected),
            "{name}: from the canonical form"
        );
    }
    let mut tampered: HashSet<(&str, SigmaKind)> = HashSet::new();
    for c in v.cases.iter().filter(|c| c.kind != SigmaKind::Valid) {
        let of = valid[c.name.as_str()];
        assert_eq!((&c.proposition, &c.secrets), (&of.proposition, &of.secrets), "{} ({:?})", c.name, c.kind);
        assert_eq!(c.message == of.message, c.kind != SigmaKind::OtherMessage, "{} ({:?})", c.name, c.kind);
        if c.kind == SigmaKind::OtherMessage {
            let p = Proposition::from_value(&to_value(&c.proposition)).unwrap();
            let secrets: Vec<Vec<u8>> = c.secrets.iter().map(|s| hex0x(s)).collect();
            assert_ne!(proved(&p, &secrets, &hex0x(&c.message), &seed(&c.name)), hex0x(&c.proof), "{}", c.name);
        }
        assert!(tampered.insert((c.name.as_str(), c.kind)), "{} ({:?}) once", c.name, c.kind);
    }
    let kinds = [
        SigmaKind::OtherMessage,
        SigmaKind::FlippedResponse,
        SigmaKind::FlippedChallenge,
        SigmaKind::TrailingByte,
        SigmaKind::Truncated,
    ];
    let every: HashSet<(&str, SigmaKind)> = VALID.iter().flat_map(|n| kinds.map(|k| (*n, k))).collect();
    assert_eq!(tampered, every, "each valid case tampered once in each way");
}

/// The rows of `sigma_refusals_v3.json` whose proposition does not decode: the prover refuses each, holding the
/// row's refusal whole, as `InvalidProposition`.
const REFUSED_PROPOSITIONS: [&str; 15] = [
    "not-an-object",
    "unknown-type",
    "missing-field",
    "extra-field",
    "pk-not-bytes",
    "identity-pk",
    "empty-and",
    "threshold-k-0",
    "threshold-k-over-n",
    "pk-32-bytes",
    "pk-prefix-05",
    "pk-x-equal-to-p",
    "pk-off-curve",
    "bad-proposition-and-short-proof",
    "bad-point-and-short-proof",
];

/// The other rows: a refusal of the proof (its length or a response), or a verdict, none of which the prover can
/// reach, as it reads no proof. Each holds `dlog(42·G)`, which the prover proves from 42; under the row file's own
/// seed (`SigmaRefusalVectors`), its proof for `valid`'s message is that row's proof.
const PROVABLE: [&str; 6] =
    ["valid", "other-message", "short-proof", "long-proof", "empty-proof", "response-out-of-range"];

#[test]
fn the_prover_refuses_every_refusal_row_whose_proposition_it_reaches() {
    let v: SigmaRefusalVectors = load("sigma_refusals_v3.json");
    assert_eq!(v.cases.len(), 21, "rows");
    let (mut refused, mut provable) = (BTreeSet::new(), BTreeSet::new());
    for row in &v.cases {
        let form = dilf4s_core::cbor::decode(&bytes(&row.proposition)).unwrap();
        let message = bytes(&row.message);
        let ours = sigma::prove_value_with_seed(&form, &[secret(42)], &message, &seed("refusals"));
        match &row.outcome {
            SigmaOutcome::SigmaFailure(SigmaFailure { error })
                if matches!(error.kind(), SigmaErrorKind::InvalidProposition | SigmaErrorKind::InvalidPoint) =>
            {
                assert_eq!(ours, Err(SigmaProverError::InvalidProposition { error: error.clone() }), "{}", row.name);
                refused.insert(row.name.as_str());
            }
            _ => {
                let proof = ours.unwrap_or_else(|e| panic!("{}: {e}", row.name));
                assert_eq!(sigma::verify_value(&form, &proof, &message), Ok(true), "{}", row.name);
                if row.name == "valid" {
                    assert_eq!(proof, bytes(&row.proof), "valid: the row's proof");
                }
                provable.insert(row.name.as_str());
            }
        }
    }
    assert_eq!(refused, BTreeSet::from(REFUSED_PROPOSITIONS), "the refused propositions");
    assert_eq!(provable, BTreeSet::from(PROVABLE), "the rows the prover proves");
}

/// The reference's recorded proofs of wide thresholds (`SigmaSuite`, "wide thresholds prove byte for byte"): SHA-256
/// of each, from the secrets `1000 + i` under 32 bytes of 7, for the message `bench`.
#[test]
fn wide_thresholds_prove_as_the_reference_recorded() {
    let ws: Vec<u64> = (0..255).map(|i| 1000 + i).collect();
    let ks: Vec<Proposition> = ws.iter().map(|w| dlog(*w)).collect();
    let secrets = |ws: &[u64]| ws.iter().map(|w| secret(*w)).collect::<Vec<_>>();
    let threshold = |k: usize, of: &[Proposition]| Proposition::threshold(k, of.to_vec()).unwrap();
    let cases = [
        (
            "1-of-255",
            threshold(1, &ks),
            secrets(&ws[..1]),
            "6e0efc7fbc2f53bf4edee173cf1b28f960ab61cf50c0fcb17329b1fb37e9cefd",
        ),
        (
            "128-of-255",
            threshold(128, &ks),
            secrets(&ws[..128]),
            "d3a70688e86ca8b9e6e5461d91400289c22a4fc9a52c3c641c661b1aeb2a3ccd",
        ),
        (
            "255-of-255",
            threshold(255, &ks),
            secrets(&ws),
            "542ccfc4708049be53ae4da7ba2b64109e1353abf4efc4dccd62c2e168fb7a17",
        ),
        (
            "or(2-of-6, key), by the key",
            Proposition::or(vec![threshold(2, &ks[..6]), ks[200].clone()]).unwrap(),
            secrets(&ws[200..201]),
            "d30f4f25f747c0ed5daa1b05d094992b1aecbc89211cd4d59911cdb743b40304",
        ),
        (
            "2-of-6",
            threshold(2, &ks[..6]),
            secrets(&ws[..2]),
            "3fa4ef7e97f3fbdcf9b326cf29ceadccdd8783cbce81486392c32ccd3a8037e8",
        ),
    ];
    for (name, p, known, digest) in cases {
        let proof = proved(&p, &known, b"bench", &[7; 32]);
        assert_eq!(Sha256::hash_parts(&[&proof]).to_vec(), bytes(digest), "{name}");
    }
}

// ---- the prover's own behaviour

/// Every shape of the reference's prover cases (`SigmaSuite`, "our prover"): each proof verifies, for its message
/// only, at its exact length; another seed gives another proof.
#[test]
fn every_connective_proves_and_a_fresh_seed_gives_a_fresh_proof() {
    let (sk, stranger) = ([3u64, 5, 9], dlog(7));
    let keys: Vec<Proposition> = sk.iter().map(|w| dlog(*w)).collect();
    let s = |ws: &[u64]| ws.iter().map(|w| secret(*w)).collect::<Vec<_>>();
    // ZeroJoin (sigma.md section 8): Alice's x, Bob's y, and (c1, c2) = (y·G, xy·G)
    let (x, y) = (11u64, 13u64);
    let point = |w: u64| key(w);
    let (g, gx, c1, c2) = (point(1), point(x), point(y), point(x * y));
    let tuple = |g: &[u8], h: &[u8], u: &[u8], v: &[u8]| Proposition::dh_tuple(g, h, u, v).unwrap();
    let half_mix = Proposition::or(vec![tuple(&g, &gx, &c2, &c1), tuple(&g, &gx, &c1, &c2)]).unwrap();
    let full_mix_alice = Proposition::or(vec![Proposition::dlog(&c2).unwrap(), tuple(&g, &c1, &gx, &c2)]).unwrap();
    let full_mix_bob = Proposition::or(vec![Proposition::dlog(&c1).unwrap(), tuple(&g, &c2, &gx, &c1)]).unwrap();
    let dht_x = tuple(&g, &c1, &gx, &c2);
    let more = [dlog(21), dlog(22)];
    let or = |cs: Vec<Proposition>| Proposition::or(cs).unwrap();
    let and = |cs: Vec<Proposition>| Proposition::and(cs).unwrap();
    let threshold = |k, cs: Vec<Proposition>| Proposition::threshold(k, cs).unwrap();
    let cases = [
        ("dlog", keys[0].clone(), s(&[3])),
        ("and", and(keys[..2].to_vec()), s(&[3, 5])),
        ("ring of three, signed by the second", or(keys.clone()), s(&[5])),
        ("ring with a stranger, signed by the last", or(vec![stranger.clone(), keys[2].clone()]), s(&[9])),
        ("2-of-3 by the first and the last", threshold(2, keys.clone()), s(&[3, 9])),
        (
            "3-of-4 nested in an and",
            and(vec![keys[0].clone(), threshold(3, [keys.clone(), vec![stranger.clone()]].concat())]),
            s(&sk),
        ),
        ("an or of thresholds", or(vec![threshold(1, vec![stranger.clone()]), threshold(2, keys.clone())]), s(&[3, 5])),
        ("ZeroJoin: Bob spends the half-mix", half_mix, s(&[y])),
        ("ZeroJoin: Alice spends her full-mix output", full_mix_alice, s(&[x])),
        ("ZeroJoin: Bob spends his", full_mix_bob, s(&[y])),
        ("an and of a key and a DH tuple", and(vec![keys[0].clone(), dht_x.clone()]), s(&[3, x])),
        ("(A or B) and (C or D), signed by B and C", and(vec![or(keys[..2].to_vec()), or(more.to_vec())]), s(&[5, 21])),
        (
            "an or of an and and a threshold, signed through the threshold",
            or(vec![and(vec![stranger.clone(), keys[0].clone()]), threshold(2, keys.clone())]),
            s(&[5, 9]),
        ),
        ("a 2-of-3 of keys in an and with a DH tuple", and(vec![threshold(2, keys.clone()), dht_x]), s(&[3, 9, x])),
    ];
    for (name, p, ws) in cases {
        let one = proved(&p, &ws, b"msg", &[1]);
        assert_ne!(one, proved(&p, &ws, b"msg", &[2]), "{name}: another seed");
    }
}

/// Every k-of-n threshold and every ring up to five keys, from every set of secrets that satisfies it: the proof
/// verifies. A set that does not satisfy it is refused.
#[test]
fn every_small_threshold_proves_from_every_satisfying_set_of_secrets() {
    for n in 1..=5usize {
        let ws: Vec<u64> = (1..=n as u64).map(|i| 1_000_003 * i + 1).collect();
        let keys: Vec<Proposition> = ws.iter().map(|w| dlog(*w)).collect();
        for k in 1..=n {
            let p = Proposition::threshold(k, keys.clone()).unwrap();
            for known in 0u32..1 << n {
                let secrets: Vec<Vec<u8>> =
                    ws.iter().enumerate().filter(|(i, _)| known & (1 << i) != 0).map(|(_, w)| secret(*w)).collect();
                if secrets.len() >= k {
                    proved(&p, &secrets, b"msg", &known.to_be_bytes());
                } else {
                    let refused = sigma::prove_with_seed(&p, &secrets, b"msg", &[0]);
                    assert_eq!(refused, Err(SigmaProverError::UnsatisfiedProposition), "{k}-of-{n} from {known:b}");
                }
            }
        }
        let ring = Proposition::or(keys).unwrap();
        for w in &ws {
            proved(&ring, &[secret(*w)], b"msg", &[1]);
        }
    }
}

/// A secret is a big-endian integer of any length; one that is not in `[1, q)` witnesses nothing, so alone it proves
/// nothing. Every usable secret, in its order, enters the randomness, whether it witnesses a leaf or not.
#[test]
fn secrets_are_integers_and_those_outside_the_scalars_witness_nothing() {
    let p = dlog(42);
    let unsatisfied = Err(SigmaProverError::UnsatisfiedProposition);
    let q = U256::from_be_hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let be = |n: U256| n.to_be_bytes().to_vec();
    let mut q_plus_42 = vec![0x01];
    q_plus_42.extend(be(q.wrapping_add(&U256::from(42u64))));
    let no_scalars: [Vec<u8>; 6] =
        [vec![], vec![0], vec![0; 40], be(q), q_plus_42, be(U256::from(42u64).wrapping_add(&q))];
    for s in &no_scalars {
        assert_eq!(sigma::prove_with_seed(&p, &[s], b"m", &[1]), unsatisfied, "{s:02x?}");
    }
    assert_eq!(sigma::prove_with_seed(&p, &[secret(7)], b"m", &[1]), unsatisfied, "another key's secret");
    assert_eq!(sigma::prove_with_seed(&p, &[] as &[&[u8]], b"m", &[1]), unsatisfied, "no secret");
    // 42 written in 1, 32 and 40 bytes is one secret
    let short = proved(&p, &[secret(42)], b"m", &[1]);
    let mut wide = vec![0; 40];
    wide[39] = 42;
    assert_eq!(proved(&p, &[wide.clone()], b"m", &[1]), short, "leading zeros");
    assert_eq!(proved(&p, &[be(U256::from(42u64))], b"m", &[1]), short, "32 bytes");
    // a secret outside the scalars is left out of the randomness, another usable one enters it
    assert_eq!(proved(&p, &[be(q), secret(42)], b"m", &[1]), short, "q is left out");
    let with_other = proved(&p, &[secret(7), secret(42)], b"m", &[1]);
    assert_ne!(with_other, short, "7 enters the randomness");
    assert_ne!(proved(&p, &[secret(42), secret(7)], b"m", &[1]), with_other, "in its order");
}

/// The nonce of a single `dlog` proof: `r = z − e·w`, from its challenge `e` (24 bytes) and response `z`.
fn nonce(proof: &[u8], w: u64) -> Scalar {
    use k256::elliptic_curve::PrimeField as _;
    let (e, z) = proof.split_at(24);
    let mut wide = [0u8; 32];
    wide[8..].copy_from_slice(e);
    let scalar = |b: [u8; 32]| Option::<Scalar>::from(Scalar::from_repr(b.into())).unwrap();
    scalar(z.try_into().unwrap()) - scalar(wide) * Scalar::from(w)
}

/// GAP-40, closed by the framed key (section 7). Under the old, unframed key `K = H(D ‖ seed ‖ secrets ‖ statement ‖
/// message)`, a call with the secret `w` and the message `M1 = T ‖ S ‖ M2`, and a call with `w` and the extra
/// secrets `S ‖ T` (cut into 32-byte scalars) and the message `M2`, hash the same bytes: under one seed they draw one
/// nonce for two messages, which reveals `w`. Under the framed key they draw two.
#[test]
fn a_repeated_seed_with_extra_secrets_draws_another_nonce() {
    let w = 4_242_424_242u64;
    let p = dlog(w);
    // S: the statement, the transcript with no commitment (section 4)
    let statement = [&[0x01, 0x00, 0x27, 0x10, 0x01, 0x08, 0xcd][..], &key(w), &[0x73, 0x00, 0x00, 0x00]].concat();
    assert_eq!(statement.len(), 44);
    let padding = [0x5a; 20];
    let extra: Vec<Vec<u8>> = [&statement[..], &padding].concat().chunks(32).map(<[u8]>::to_vec).collect();
    let order = U256::from_be_hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    for x in &extra {
        let x = U256::from_be_slice(x);
        assert!(x != U256::ZERO && x < order, "each extra secret is usable");
    }
    let m2 = b"pay bob".to_vec();
    let m1 = [&padding[..], &statement, &m2].concat();
    let seed = [9u8; 32];
    let with_extra: Vec<Vec<u8>> = [vec![be32(w)], extra.clone()].concat();
    let unframed = |secrets: &[Vec<u8>], message: &[u8]| {
        [&b"dilf4s/sigma/prover/v1"[..], &seed, &secrets.concat(), &statement, message].concat()
    };
    assert_eq!(unframed(&[be32(w)], &m1), unframed(&with_extra, &m2), "the unframed key's input is one for both");
    let first = proved(&p, &[secret(w)], &m1, &seed);
    let second = proved(&p, &with_extra, &m2, &seed);
    assert_ne!(first[..24], second[..24], "two messages, two challenges");
    assert_ne!(nonce(&first, w), nonce(&second, w), "and two nonces");
}

/// `w` as 32 big-endian bytes.
fn be32(w: u64) -> Vec<u8> {
    let mut b = vec![0u8; 24];
    b.extend(w.to_be_bytes());
    b
}

/// A tuple that is not Diffie-Hellman has no witness; the prover's proof of one that is does not verify once any
/// point changes (`SigmaSuite`).
#[test]
fn a_dh_tuple_is_proved_only_from_its_witness() {
    let (w, h) = (4242u64, 99u64);
    let (g, gh, gw, ghw) = (key(1), key(h), key(w), key(h * w));
    let good = Proposition::dh_tuple(&g, &gh, &gw, &ghw).unwrap();
    let proof = proved(&good, &[secret(w)], b"msg", &[1]);
    let other = key(5);
    let not_dh = Proposition::dh_tuple(&g, &gh, &gw, &key(h * (w + 1))).unwrap();
    for (name, p) in [
        ("u and v swapped", Proposition::dh_tuple(&g, &gh, &ghw, &gw).unwrap()),
        ("not a DH tuple", not_dh.clone()),
        ("another base g", Proposition::dh_tuple(&other, &gh, &gw, &ghw).unwrap()),
        ("another base h", Proposition::dh_tuple(&g, &other, &gw, &ghw).unwrap()),
    ] {
        assert_eq!(sigma::verify(&p, &proof, b"msg"), Ok(false), "{name}");
    }
    assert_eq!(
        sigma::prove_with_seed(&not_dh, &[secret(w)], b"msg", &[1]),
        Err(SigmaProverError::UnsatisfiedProposition)
    );
}

/// A proposition 64 deep proves: a chain of `and`, `or` and threshold levels around one key, each `or` beside another
/// key and each threshold after a third.
#[test]
fn the_deepest_proposition_proves() {
    let level = |c: Proposition, level: usize| {
        let wrapped = match level % 3 {
            0 => Proposition::and(vec![c]),
            1 => Proposition::or(vec![c, dlog(5)]),
            _ => Proposition::threshold(1, vec![dlog(7), c]),
        };
        wrapped.unwrap()
    };
    let deepest = (1..sigma::MAX_DEPTH).fold(dlog(3), level);
    assert_eq!(deepest.depth(), sigma::MAX_DEPTH);
    proved(&deepest, &[secret(3)], b"msg", &[1]);
    proved(&deepest, &[secret(5)], b"msg", &[1]);
    proved(&deepest, &[secret(7)], b"msg", &[1]);
}

/// A random number generator that counts what it gives: a fixed stream, standing in for the operating system's, or
/// a generator that fails with `failing`'s code (through `try_fill_bytes`; its `fill_bytes` would panic).
struct Counted {
    next: u8,
    drawn: usize,
    failing: Option<core::num::NonZeroU32>,
}

impl rand_core::RngCore for Counted {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        assert!(self.failing.is_none(), "a failing generator is read through try_fill_bytes");
        for d in dest.iter_mut() {
            *d = self.next;
            self.next = self.next.wrapping_add(1);
        }
        self.drawn += dest.len();
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        if let Some(code) = self.failing {
            return Err(rand_core::Error::from(code));
        }
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for Counted {}

/// `prove` draws its 32-byte seed and proves under it; `prove_value` decodes the proposition before it draws. A
/// generator that fails is `Randomness`, holding its error.
#[test]
fn prove_draws_its_seed_from_the_generator_after_the_proposition_decodes() {
    let p = dlog(42);
    let mut rng = Counted { next: 0, drawn: 0, failing: None };
    let proof = sigma::prove(&p, &[secret(42)], b"m", &mut rng).unwrap();
    assert_eq!(rng.drawn, sigma::SEED_LENGTH);
    let seed: Vec<u8> = (0..32).collect();
    assert_eq!(proof, proved(&p, &[secret(42)], b"m", &seed), "the seed drawn");
    let form = Value::map([("type".to_owned(), Value::text("dlog"))]).unwrap();
    let refused = SigmaProverError::InvalidProposition {
        error: SigmaError::InvalidProposition {
            reason: SigmaPropositionReason::Fields { proposition: SigmaPropositionType::Dlog, count: 1 },
        },
    };
    match sigma::prove_value(&form, &[secret(42)], b"m", &mut rng) {
        Err(ProveError::Refused(e)) => assert_eq!(e, refused),
        other => panic!("expected the form's refusal, got {other:?}"),
    }
    assert_eq!(rng.drawn, sigma::SEED_LENGTH, "nothing drawn for a form that does not decode");
    let form =
        Value::map([("type".to_owned(), Value::text("dlog")), ("pk".to_owned(), Value::bytes(key(42)))]).unwrap();
    let again = sigma::prove_value(&form, &[secret(42)], b"m", &mut rng).unwrap();
    assert_eq!(rng.drawn, 2 * sigma::SEED_LENGTH);
    assert_eq!(again, proved(&p, &[secret(42)], b"m", &(32..64).collect::<Vec<u8>>()), "the next seed");
}

#[test]
fn a_generator_that_fails_proves_nothing_and_its_error_is_kept() {
    let code = core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START + 7).unwrap();
    let mut failing = Counted { next: 0, drawn: 0, failing: Some(code) };
    for result in [
        sigma::prove(&dlog(42), &[secret(42)], b"m", &mut failing),
        sigma::prove_value(&to_value_of_dlog(42), &[secret(42)], b"m", &mut failing),
    ] {
        match result {
            Err(ProveError::Randomness(e)) => assert_eq!(e.code(), Some(code), "the generator's own error"),
            other => panic!("expected the generator's failure, got {other:?}"),
        }
    }
    // the proposition is decoded first: a form that does not decode is refused without drawing
    let form = Value::map([("type".to_owned(), Value::text("dlog"))]).unwrap();
    let refused = SigmaProverError::InvalidProposition {
        error: SigmaError::InvalidProposition {
            reason: SigmaPropositionReason::Fields { proposition: SigmaPropositionType::Dlog, count: 1 },
        },
    };
    match sigma::prove_value(&form, &[secret(42)], b"m", &mut failing) {
        Err(e @ ProveError::Refused(_)) => {
            let source = core::error::Error::source(&e).and_then(|s| s.downcast_ref::<SigmaProverError>());
            assert_eq!(source, Some(&refused), "the refusal is the error's source");
        }
        other => panic!("expected the form's refusal, got {other:?}"),
    }
    assert_eq!(failing.drawn, 0);
}

fn to_value_of_dlog(w: u64) -> Value {
    Value::map([("type".to_owned(), Value::text("dlog")), ("pk".to_owned(), Value::bytes(key(w)))]).unwrap()
}

/// A secret given as any `AsRef<[u8]>`, here one that holds no bytes of its own.
#[derive(Clone, Copy)]
struct FortyTwo;

impl AsRef<[u8]> for FortyTwo {
    fn as_ref(&self) -> &[u8] {
        &[42]
    }
}

/// Usable secrets are kept as they are found, however many: a witness after many other secrets is found, and secrets
/// that hold no bytes of their own read as their bytes.
#[test]
fn many_secrets_are_read_in_order_wherever_the_witness_stands() {
    let p = dlog(42);
    let others: Vec<Vec<u8>> = (1..=200u64).filter(|w| *w != 42).map(secret).collect();
    let witness_last: Vec<Vec<u8>> = others.iter().cloned().chain([secret(42)]).collect();
    let proof = proved(&p, &witness_last, b"m", &[1]);
    assert_ne!(proof, proved(&p, &[secret(42)], b"m", &[1]), "every usable secret enters the randomness");
    let expected = proved(&p, &vec![secret(42); 150], b"m", &[1]);
    assert_eq!(sigma::prove_with_seed(&p, &[FortyTwo; 150], b"m", &[1]), Ok(expected), "a secret read through AsRef");
    assert_eq!(
        sigma::prove_with_seed(&p, &[[0u8; 0]; 1 << 16], b"m", &[1]),
        Err(SigmaProverError::UnsatisfiedProposition),
        "empty secrets witness nothing"
    );
}
