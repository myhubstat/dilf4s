//! `shared/vectors/poseidon_v1.json`, the constant tables (pinned digests and a Grain LFSR derivation), the two
//! evaluation forms, and the Poseidon Merkle tree. The crate ships only the optimised form; the base form (the round
//! constants and the rounds as defined) is derived here, as Scala's `PoseidonDerivation` does, to check it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    reason = "tests fail by panicking, and run with std"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::LazyLock;

use common::load;
use dilf4s_core::codec::{DecodeReason, ValueKind};
use dilf4s_core::generated::codec_errors::{DecodeRefusal, IntegerBound, PathSegment};
use dilf4s_core::generated::poseidon_vectors::PoseidonVectors;
use dilf4s_core::hash::{Digest, Hasher, Sha256};
use dilf4s_core::value::Value;
use dilf4s_proofs::poseidon::merkle::{
    MAX_DEPTH, PoseidonEncodingReason, PoseidonMerkleError, PoseidonMerkleProof, compute_root, tree_root,
    verify_absence, verify_inclusion, zero_hashes,
};
use dilf4s_proofs::poseidon::{
    self, FULL_ROUNDS, Fr, Params, PoseidonError, compress, constants, fr_from_be_bytes, fr_from_int, fr_to_be_bytes,
    fr_to_int, hash,
};
use num_bigint::{BigInt, BigUint};

fn fr(s: &str) -> Fr {
    fr_from_int(&BigInt::from_str(s).unwrap()).unwrap()
}

fn dec(x: Fr) -> String {
    fr_to_int(x).to_string()
}

fn r() -> BigUint {
    BigUint::from_str("21888242871839275222246405745257275088548364400416034343698204186575808495617").unwrap()
}

#[test]
fn hash_vectors() {
    let v: PoseidonVectors = load("poseidon_v1.json");
    for c in &v.poseidon {
        let inputs: Vec<Fr> = c.inputs.iter().map(|s| fr(s)).collect();
        assert_eq!(dec(hash(&inputs).unwrap()), c.output, "{:?}", c.inputs);
        assert_eq!(dec(hash_reference(&inputs)), c.output, "{:?} reference", c.inputs);
    }
    // circomlibjs known answers from Scala's PoseidonSuite
    let rm1 = fr_from_int(&BigInt::from(r() - 1u32)).unwrap();
    assert_eq!(
        dec(poseidon::hash1(rm1)),
        "3366645945435192953002076803303112651887535928162668198103357554665518664470"
    );
    assert_eq!(
        dec(hash(&[fr("1"), fr("2")]).unwrap()),
        "7853200120776062878684798364095072458815029376092732009249414926327459813530"
    );
    assert_eq!(hash(&[]).unwrap_err(), PoseidonError::InputCount { count: 0, max: 4 });
    assert_eq!(hash(&[fr("1"); 5]).unwrap_err(), PoseidonError::InputCount { count: 5, max: 4 });
    assert_eq!(compress(fr("1"), fr("2")), poseidon::hash2(fr("1"), fr("2")));
    eprintln!("poseidon: {} hash vectors", v.poseidon.len());
}

#[test]
fn optimised_and_reference_forms_agree() {
    // a deterministic spread of inputs: small, large and edge values
    let mut seed = Sha256::hash_parts(&[b"poseidon"]);
    let mut next = || {
        seed = Sha256::hash_parts(&[&seed]);
        let mut b = seed;
        b[0] &= 0x1f;
        fr_from_be_bytes(&b).unwrap()
    };
    let edges = [fr("0"), fr("1"), fr_from_int(&BigInt::from(r() - 1u32)).unwrap()];
    for n in 1..=4 {
        for round in 0..20 {
            let inputs: Vec<Fr> = (0..n).map(|i| if round < 3 { edges[(round + i) % 3] } else { next() }).collect();
            assert_eq!(hash(&inputs).unwrap(), hash_reference(&inputs), "{n} inputs, case {round}");
        }
    }
}

/// The digest over the base round constants and the shipped tables, in `PoseidonDerivation.digest`'s order.
fn digest_of<const T: usize, const RP: usize, const N: usize>(base: &Base<T>, p: &Params<T, RP, N>) -> String {
    let join = |xs: Vec<Fr>| xs.into_iter().map(dec).collect::<Vec<_>>().join(",");
    let flat = |m: &[[Fr; T]]| m.iter().flatten().copied().collect::<Vec<_>>();
    let mut constants: Vec<Fr> = p.first.to_vec();
    constants.extend(flat(&p.full_first));
    constants.extend(p.opened);
    constants.extend(p.partial);
    constants.extend(flat(&p.full_last));
    let sparse: Vec<Fr> = p.sparse_w.iter().zip(&p.sparse_v).flat_map(|(w, v)| w.iter().chain(v).copied()).collect();
    let tables = [flat(&base.round_constants), flat(&p.mds), constants, sparse, flat(&p.mds), flat(&p.pre_sparse)];
    let text = tables.into_iter().map(join).collect::<Vec<_>>().join(";");
    dilf4s_core::hex::encode(Digest::<Sha256>::of(text.as_bytes()).as_bytes())
}

/// The digests of circomlibjs's tables at commit 48b3ab37, as Scala's `PoseidonSuite` pins them.
#[test]
fn tables_match_the_pinned_circomlibjs_digests() {
    let b = &*BASE;
    assert_eq!(
        digest_of(&b.w2, &constants::WIDTH2),
        "d5e58f509cc3494297ac43fd51badea46b75bcc505b18cd31dffa274fe154149"
    );
    assert_eq!(
        digest_of(&b.w3, &constants::WIDTH3),
        "38e80297a0e0ecd5a20acc1cf519eb5eb898e924e2ae68808b49c7027e7e0b94"
    );
    assert_eq!(
        digest_of(&b.w4, &constants::WIDTH4),
        "6bc25738e42a0b5a18ca2b5d262ce7da4f3aa029bebf1090a08f4a466ce313b6"
    );
    assert_eq!(
        digest_of(&b.w5, &constants::WIDTH5),
        "fb21c20f55dc308123237c06f8838aa22772201c518746bb2ca699f0a4b7530e"
    );
}

// ---- the Grain LFSR derivation (zk.md §3, Constants)

struct Grain(Vec<u8>);

impl Grain {
    fn new(t: usize, rp: usize) -> Self {
        let field = |value: usize, width: usize| (0..width).rev().map(move |i| ((value >> i) & 1) as u8);
        let mut reg: Vec<u8> = field(1, 2).chain(field(0, 4)).chain(field(254, 12)).chain(field(t, 12)).collect();
        reg.extend(field(8, 10).chain(field(rp, 10)));
        reg.extend([1u8; 30]);
        assert_eq!(reg.len(), 80);
        let mut g = Self(reg);
        for _ in 0..160 {
            g.step();
        }
        g
    }

    fn step(&mut self) -> u8 {
        let b = &self.0;
        let new = b[62] ^ b[51] ^ b[38] ^ b[23] ^ b[13] ^ b[0];
        self.0.remove(0);
        self.0.push(new);
        new
    }

    fn bit(&mut self) -> u8 {
        loop {
            let (a, b) = (self.step(), self.step());
            if a == 1 {
                return b;
            }
        }
    }

    fn bits(&mut self) -> BigUint {
        (0..254).fold(BigUint::from(0u32), |v, _| (v << 1u32) + BigUint::from(self.bit()))
    }
}

/// One width's base form: round constants per round and the MDS matrix, as the Grain LFSR yields them.
struct Base<const T: usize> {
    round_constants: Vec<[Fr; T]>,
    mds: [[Fr; T]; T],
}

impl<const T: usize> Base<T> {
    /// Derived for the width and partial rounds of `_shipped`.
    fn derive<const RP: usize, const N: usize>(_shipped: &Params<T, RP, N>) -> Self {
        let modulus = r();
        let element = |v: &BigUint| fr_from_int(&BigInt::from(v.clone())).unwrap();
        let mut g = Grain::new(T, RP);
        let mut rc = Vec::new();
        while rc.len() < (FULL_ROUNDS + RP) * T {
            let v = g.bits();
            if v < modulus {
                rc.push(element(&v));
            }
        }
        let points: Vec<BigUint> = (0..2 * T).map(|_| g.bits() % &modulus).collect();
        let mds = std::array::from_fn(|i| {
            std::array::from_fn(|j| {
                let sum = (&points[i] + &points[T + j]) % &modulus;
                element(&sum.modpow(&(&modulus - 2u32), &modulus))
            })
        });
        let round_constants = rc.as_chunks::<T>().0.to_vec();
        Self { round_constants, mds }
    }

    /// The permutation as defined: each round adds its constants, applies the S-box to every element (full rounds)
    /// or to element 0 (partial rounds), and multiplies by the MDS matrix.
    fn permute(&self, state: [Fr; T]) -> [Fr; T] {
        let half = FULL_ROUNDS / 2;
        let partial = half..self.round_constants.len() - half;
        let pow5 = |x: Fr| x * x * x * x * x;
        self.round_constants.iter().enumerate().fold(state, |s, (r, c)| {
            let added: [Fr; T] = std::array::from_fn(|i| s[i] + c[i]);
            let boxed: [Fr; T] =
                std::array::from_fn(|i| if i == 0 || !partial.contains(&r) { pow5(added[i]) } else { added[i] });
            std::array::from_fn(|i| (0..T).map(|j| self.mds[i][j] * boxed[j]).sum())
        })
    }

    /// `poseidon(inputs)`, over the state `[0, x1, ..., xn]`.
    fn hash(&self, inputs: &[Fr]) -> Fr {
        let state = std::array::from_fn(|i| if i == 0 { fr("0") } else { inputs[i - 1] });
        self.permute(state)[0]
    }
}

struct Bases {
    w2: Base<2>,
    w3: Base<3>,
    w4: Base<4>,
    w5: Base<5>,
}

static BASE: LazyLock<Bases> = LazyLock::new(|| Bases {
    w2: Base::derive(&constants::WIDTH2),
    w3: Base::derive(&constants::WIDTH3),
    w4: Base::derive(&constants::WIDTH4),
    w5: Base::derive(&constants::WIDTH5),
});

/// `poseidon(inputs)` through the rounds as defined, over the derived base form, for 1 to 4 inputs.
fn hash_reference(inputs: &[Fr]) -> Fr {
    let b = &*BASE;
    match inputs.len() {
        1 => b.w2.hash(inputs),
        2 => b.w3.hash(inputs),
        3 => b.w4.hash(inputs),
        4 => b.w5.hash(inputs),
        n => panic!("{n} inputs"),
    }
}

#[test]
fn grain_lfsr_derives_the_mds_tables() {
    let b = &*BASE;
    assert_eq!(b.w2.mds, constants::WIDTH2.mds, "width 2");
    assert_eq!(b.w3.mds, constants::WIDTH3.mds, "width 3");
    assert_eq!(b.w4.mds, constants::WIDTH4.mds, "width 4");
    assert_eq!(b.w5.mds, constants::WIDTH5.mds, "width 5");
    let rounds = [b.w2.round_constants.len(), b.w3.round_constants.len(), b.w4.round_constants.len()];
    assert_eq!(rounds, [64, 65, 64]);
    assert_eq!(b.w5.round_constants.len(), 68);
}

#[test]
fn field_elements_are_canonical() {
    let r_bytes = {
        let mut b = [0u8; 32];
        let rb = r().to_bytes_be();
        b[32 - rb.len()..].copy_from_slice(&rb);
        b
    };
    let refused = |negative, bits| PoseidonError::NonCanonical { negative, bits };
    assert_eq!(fr_from_be_bytes(&r_bytes).unwrap_err(), refused(false, 254));
    assert_eq!(fr_from_be_bytes(&[0u8; 31]).unwrap_err(), refused(false, 0));
    assert_eq!(fr_from_be_bytes(&[0x7f; 40]).unwrap_err(), refused(false, 319));
    // by sign and magnitude's bit length (conformance.md section 8): -1 has 1 bit, -2^k has k + 1
    assert_eq!(fr_from_int(&BigInt::from(-1)).unwrap_err(), refused(true, 1));
    assert_eq!(fr_from_int(&BigInt::from(-2)).unwrap_err(), refused(true, 2));
    assert_eq!(fr_from_int(&BigInt::from(-255)).unwrap_err(), refused(true, 8));
    assert_eq!(fr_from_int(&BigInt::from(-256)).unwrap_err(), refused(true, 9));
    assert_eq!(fr_from_int(&BigInt::from(-257)).unwrap_err(), refused(true, 9));
    assert_eq!(fr_from_int(&-(BigInt::from(1u8) << 300u32)).unwrap_err(), refused(true, 301));
    assert_eq!(fr_from_int(&(BigInt::from(1u8) << 300u32)).unwrap_err(), refused(false, 301));
    assert_eq!(fr_from_int(&(BigInt::from(1u8) << 254u32)).unwrap_err(), refused(false, 255));
    assert_eq!(fr_from_int(&BigInt::from(r())).unwrap_err(), refused(false, 254));
    assert_eq!(fr_from_int(&BigInt::from(0)).map(fr_to_be_bytes), Ok([0u8; 32]));
    assert_eq!(fr_from_int(&BigInt::from(1)).map(fr_to_be_bytes).map(|b| b[31]), Ok(1));
    let x = fr("123456789");
    assert_eq!(fr_from_be_bytes(&fr_to_be_bytes(x)).unwrap(), x);
}

/// zk.md section 4: entries apply in order, a later entry for a position replacing an earlier one and a later 0
/// emptying it, through the library's builder.
#[test]
fn build_vectors() {
    let v: PoseidonVectors = load("poseidon_v1.json");
    assert_eq!(v.builds.len(), 5);
    for b in &v.builds {
        let depth = usize::try_from(b.depth).unwrap();
        let entries = b.entries.iter().map(|e| (BigUint::from_str(&e.position).unwrap(), fr(&e.leaf)));
        assert_eq!(tree_root(depth, entries), Ok(fr(&b.root)), "{:?}", b.entries);
    }
}

/// The builder checks its depth first, as the verifiers check theirs, then each position in order, before anything is
/// hashed: a depth outside `1..=MAX_DEPTH` is `Depth`, a position not below `2^depth` is `Position`, by its bit length.
#[test]
fn the_builder_refuses_a_depth_or_position_out_of_range() {
    let at = |p: u32| BigUint::from(1u8) << p;
    let position = |bits, depth| PoseidonMerkleError::Position { negative: false, position_bits: bits, depth };
    let depth = |bits| PoseidonMerkleError::Depth { negative: false, depth_bits: bits };
    assert_eq!(tree_root(0, [(at(300), fr("1"))]), Err(depth(0)), "the depth before any position");
    assert_eq!(tree_root(MAX_DEPTH + 1, []), Err(depth(9)));
    assert_eq!(tree_root(4, [(BigUint::from(15u8), fr("1")), (at(4), fr("2")), (at(9), fr("3"))]), Err(position(5, 4)));
    assert_eq!(tree_root(4, [(at(9), fr("3")), (at(4), fr("2"))]), Err(position(10, 4)), "the first refused");
    // the empty tree's root is the top zero hash, at every depth
    for d in [1, 8, MAX_DEPTH] {
        assert_eq!(tree_root(d, []), Ok(zero_hashes(d)[d]), "depth {d}");
        assert_eq!(tree_root(d, [(BigUint::from(0u8), fr("0"))]), Ok(zero_hashes(d)[d]), "a 0 leaf is empty");
    }
    // the deepest tree's last position
    let last = at(256) - 1u8;
    let mut path: Vec<Fr> = zero_hashes(MAX_DEPTH)[..MAX_DEPTH].to_vec();
    path.reverse();
    let proof = PoseidonMerkleProof::new(last.clone(), path).unwrap();
    assert_eq!(tree_root(MAX_DEPTH, [(last, fr("9"))]), Ok(compute_root(fr("9"), &proof)));
}

#[test]
fn merkle_vectors() {
    let v: PoseidonVectors = load("poseidon_v1.json");
    let m = &v.merkle;
    let depth = usize::try_from(m.depth).unwrap();
    let root = fr(&m.root);
    let leaves: BTreeMap<BigUint, Fr> = m.leaves.iter().map(|(p, x)| (BigUint::from_str(p).unwrap(), fr(x))).collect();

    let zeros = zero_hashes(depth);
    assert_eq!(tree_root(depth, leaves.iter().map(|(p, x)| (p.clone(), *x))), Ok(root));

    for p in &m.proofs {
        let position = BigUint::from_str(&p.position).unwrap();
        let siblings: Vec<Fr> = p.siblings.iter().map(|s| fr(s)).collect();
        let proof = PoseidonMerkleProof::new(position.clone(), siblings).unwrap();
        let value = proof.to_value().unwrap();
        assert_eq!(value, generated(&proof), "the generated encoder's value");
        assert_eq!(PoseidonMerkleProof::from_value(&value).unwrap(), proof);
        if let Some(leaf) = leaves.get(&position) {
            assert_eq!(verify_inclusion(*leaf, &proof, root, depth), Ok(true), "position {position}");
            assert_eq!(verify_absence(&proof, root, depth), Ok(false));
            assert_eq!(verify_inclusion(*leaf + fr("1"), &proof, root, depth), Ok(false));
        } else {
            assert_eq!(verify_absence(&proof, root, depth), Ok(true), "position {position} empty");
            assert_eq!(verify_inclusion(fr("1"), &proof, root, depth), Ok(false));
        }
        assert_ne!(compute_root(fr("0"), &proof), compute_root(fr("5"), &proof));
    }
    // an empty tree's root is the top zero hash
    let empty = PoseidonMerkleProof::new(BigUint::from(3u32), zeros[..depth].iter().rev().copied().collect()).unwrap();
    assert_eq!(verify_absence(&empty, zeros[depth], depth), Ok(true));
    eprintln!("poseidon: merkle depth {depth}, {} proofs", m.proofs.len());
}

/// The verifier's depth binds the proof's: a path of another length is refused before it is folded, so neither an
/// inner node nor the root can be shown as a leaf by a shorter path (zk.md section 4).
#[test]
fn the_verifier_depth_binds_the_proof() {
    let (l, rr) = (fr("5"), fr("7"));
    let r = compress(l, rr);
    let path = |position: u32, siblings: Vec<Fr>| PoseidonMerkleProof::new(BigUint::from(position), siblings).unwrap();
    // depth 1: the matching path is accepted, a wrong root is false
    assert_eq!(verify_inclusion(l, &path(0, vec![rr]), r, 1), Ok(true));
    assert_eq!(verify_inclusion(l, &path(0, vec![rr]), r + fr("1"), 1), Ok(false));
    assert_eq!(verify_absence(&path(0, vec![rr]), r, 1), Ok(false));
    // a depth-2 tree whose left subtree is R: R's children are not leaves of it
    let r2 = compress(r, fr("0"));
    let full = path(0, vec![fr("0"), rr]);
    assert_eq!(verify_inclusion(l, &full, r2, 2), Ok(true));
    let forged = path(0, vec![fr("0")]);
    assert_eq!(compute_root(r, &forged), r2, "the inner node R folds to the root through a one-sibling path");
    assert_eq!(
        verify_inclusion(r, &forged, r2, 2),
        Err(PoseidonMerkleError::DepthMismatch { expected: 2, actual: 1 }),
        "an inner node as a leaf"
    );
    // the root as a leaf through an empty path
    assert_eq!(
        verify_inclusion(r, &path(0, vec![]), r, 1),
        Err(PoseidonMerkleError::DepthMismatch { expected: 1, actual: 0 })
    );
    // shorter and longer than the verifier's depth
    assert_eq!(
        verify_inclusion(l, &path(0, vec![rr]), r, 2),
        Err(PoseidonMerkleError::DepthMismatch { expected: 2, actual: 1 })
    );
    assert_eq!(verify_absence(&full, r2, 1), Err(PoseidonMerkleError::DepthMismatch { expected: 1, actual: 2 }));
    // the depth's range is checked first, whatever the path
    assert_eq!(
        verify_inclusion(l, &path(0, vec![]), l, 0),
        Err(PoseidonMerkleError::Depth { negative: false, depth_bits: 0 })
    );
    assert_eq!(
        verify_inclusion(l, &full, r2, MAX_DEPTH + 1),
        Err(PoseidonMerkleError::Depth { negative: false, depth_bits: 9 })
    );
    assert_eq!(
        verify_absence(&full, r2, usize::MAX),
        Err(PoseidonMerkleError::Depth { negative: false, depth_bits: u64::from(usize::BITS) })
    );
    let zeros = zero_hashes(MAX_DEPTH);
    let deepest =
        PoseidonMerkleProof::new(BigUint::from(0u32), zeros[..MAX_DEPTH].iter().rev().copied().collect()).unwrap();
    assert_eq!(verify_absence(&deepest, zeros[MAX_DEPTH], MAX_DEPTH), Ok(true));
}

/// A proof that does not decode, by the decoder's reason, at `path` from the root (its depth the path's length).
fn undecodable(reason: DecodeReason, path: Vec<PathSegment>) -> PoseidonMerkleError {
    let depth = u64::try_from(path.len()).unwrap();
    PoseidonMerkleError::Encoding {
        reason: PoseidonEncodingReason::Value { cause: DecodeRefusal::Decode { reason, path, depth } },
    }
}

/// A path step into the map key `k`.
fn key(k: &str) -> PathSegment {
    PathSegment::Key { key: dilf4s_core::Preview::of(k) }
}

#[test]
fn malformed_merkle_proofs() {
    let s = fr("7");
    let position = |position_bits, depth| Err(PoseidonMerkleError::Position { negative: false, position_bits, depth });
    assert_eq!(PoseidonMerkleProof::new(BigUint::from(4u32), vec![s, s]), position(3, 2));
    assert!(PoseidonMerkleProof::new(BigUint::from(3u32), vec![s, s]).is_ok());
    assert!(PoseidonMerkleProof::new(BigUint::from(0u32), vec![]).is_ok());
    assert_eq!(PoseidonMerkleProof::new(BigUint::from(1u32), vec![]), position(1, 0));
    let wire = |position: BigInt, siblings: Vec<BigInt>| {
        Value::map([
            ("position".into(), Value::integer(position).unwrap()),
            (
                "siblings".into(),
                Value::array(siblings.into_iter().map(|s| Value::integer(s).unwrap()).collect()).unwrap(),
            ),
        ])
        .unwrap()
    };
    assert_eq!(PoseidonMerkleProof::from_value(&wire(BigInt::from(2), vec![BigInt::from(1)])), position(2, 1));
    // the schema's refusals, at the position and at a sibling
    let zero = || Some(IntegerBound::Exact { value: BigInt::from(0) });
    assert_eq!(
        PoseidonMerkleProof::from_value(&wire(BigInt::from(-1), vec![])),
        Err(undecodable(
            DecodeReason::IntegerRange {
                negative: true,
                bits: 1,
                lower: zero(),
                upper: Some(IntegerBound::Wide { negative: false, bits: 256 })
            },
            vec![key("position")]
        ))
    );
    assert_eq!(
        PoseidonMerkleProof::from_value(&wire(-(BigInt::from(1u8) << 64u32), vec![])),
        Err(undecodable(
            DecodeReason::IntegerRange {
                negative: true,
                bits: 65,
                lower: zero(),
                upper: Some(IntegerBound::Wide { negative: false, bits: 256 })
            },
            vec![key("position")]
        ))
    );
    assert_eq!(
        PoseidonMerkleProof::from_value(&wire(BigInt::from(0), vec![BigInt::from(r())])),
        Err(undecodable(
            DecodeReason::IntegerRange {
                negative: false,
                bits: 254,
                lower: zero(),
                upper: Some(IntegerBound::Wide { negative: false, bits: 254 })
            },
            vec![key("siblings"), PathSegment::Index { index: 0 }]
        ))
    );
    assert_eq!(
        PoseidonMerkleProof::from_value(&Value::int(0)),
        Err(undecodable(DecodeReason::ExpectedType { expected: vec![ValueKind::Map], actual: ValueKind::Int }, vec![]))
    );
    let deep = vec![BigInt::from(0); 257];
    assert_eq!(
        PoseidonMerkleProof::from_value(&wire(BigInt::from(0), deep)),
        Err(undecodable(DecodeReason::ArrayLength { actual: 257, lower: 0, upper: Some(256) }, vec![key("siblings")]))
    );
    assert_eq!(PoseidonMerkleProof::new(BigUint::from(0u32), vec![s; 257]), position(0, 257));
}

#[test]
fn a_refused_position_is_shown_by_its_size_never_its_digits() {
    let e = PoseidonMerkleProof::new(BigUint::from(1u8) << 1_000_000u32, Vec::new()).unwrap_err();
    assert_eq!(e.to_string(), "Position (negative: false, positionBits: 1000001, depth: 0)");
    assert_eq!(format!("{e:?}"), "Position { negative: false, position_bits: 1000001, depth: 0 }");
}

/// The proof's value as the generated `poseidon-merkle-proof` encoder builds it.
fn generated(proof: &PoseidonMerkleProof) -> Value {
    use dilf4s_core::codec::Model;
    dilf4s_core::generated::poseidon::PoseidonMerkleProof {
        position: BigInt::from(proof.position().clone()),
        siblings: proof.siblings().iter().map(|s| fr_to_int(*s)).collect(),
    }
    .to_value()
    .unwrap()
}

/// A proof is built from its parts, which its type bounds, with no weight budget to refuse it: the widest the type
/// allows (`MAX_DEPTH` siblings, each the largest field element, and the last position) is the generated encoder's value,
/// and so is the narrowest.
#[test]
fn a_proof_is_the_generated_encoders_value_at_every_size_its_type_allows() {
    let largest = fr_from_int(&BigInt::from(r() - 1u32)).unwrap();
    let last = (BigUint::from(1u32) << MAX_DEPTH) - 1u32;
    for proof in [
        PoseidonMerkleProof::new(last, vec![largest; MAX_DEPTH]).unwrap(),
        PoseidonMerkleProof::new(BigUint::from(0u32), Vec::new()).unwrap(),
    ] {
        let value = proof.to_value().unwrap();
        assert_eq!(value, generated(&proof), "depth {}", proof.depth());
        assert_eq!(PoseidonMerkleProof::from_value(&value), Ok(proof));
    }
}
