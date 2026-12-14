//! Sigma proving (`docs/specs/sigma.md` section 7), with the `sign` feature: a proof of a [`Proposition`] for a
//! message, from secrets for some of its leaves, that [`super::verify`] accepts and that does not reveal which branches
//! the secrets satisfy.
//!
//! - [`prove`] draws the seed, [`SEED_LENGTH`] bytes, from the caller's cryptographic random number generator; a
//!   generator that fails is [`RngError::Randomness`], holding its error.
//! - [`prove_with_seed`] takes the seed. Every random value is a hash of the seed together with the secrets, the
//!   statement and the message, each after its length or count, and the same inputs give the same proof:
//!   `shared/vectors/sigma_dilf4s_v2.json` holds such proofs. Under a seed used again, another message, proposition
//!   or list of ordered usable secrets draws independent nonces but for a negligible chance (section 7); only a proof
//!   that repeats whole repeats one. Pass a fresh seed every time.
//! - [`prove_value`] and [`prove_value_with_seed`] decode the proposition from its canonical form first
//!   ([`Proposition::from_value`]), as the JLVM passes it.
//!
//! A secret is a big-endian unsigned integer of any length. One that is not a scalar in `[1, q)` witnesses no leaf and
//! is left out, as the reference leaves it out (`SigmaProver`). Every other secret, in the order given, enters the hash
//! the randomness is drawn from, whether or not it witnesses a leaf.
//!
//! A refusal is a [`SigmaProverError`] ([`RngError::Refused`] from the entry points that draw the seed):
//! `InvalidProposition` (from the canonical form's decoding, with its whole [`crate::SigmaError`]) or
//! `UnsatisfiedProposition`. The other kinds are the reference's checks of its own state;
//! here [`invariant`] makes them where a step reads what an earlier one decided, so a broken step is a typed refusal,
//! never a panic. `InvalidChallengeLength` has no state to come from: a challenge is a 24-byte array.
//!
//! The steps walk the proposition as a tree, recursing once per level: a [`Proposition`] nests at most
//! [`super::MAX_DEPTH`] levels, so the recursion is that deep at most.
//!
//! The usable secrets are copied once each, into fixed chunks that never grow (so none moves) and are wiped when the
//! proof is made; every later step refers to them. A real
//! leaf's nonce is drawn where its commitment is made and again where its response is, so no nonce is held between
//! the steps. Each is wiped when dropped. The Blake2b states that absorb the seed and the secrets are not: the pinned
//! `blake2` 0.10 has no wiping state.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use dilf4s_core::Value;
use dilf4s_core::hash::{Blake2b256, Hasher};
use k256::elliptic_curve::bigint::ArrayEncoding as _;
use k256::elliptic_curve::ops::Reduce as _;
use k256::elliptic_curve::subtle::{ConstantTimeEq as _, CtOption};
use k256::elliptic_curve::{Curve as _, PrimeField as _};
use k256::{FieldBytes, ProjectivePoint, Scalar, Secp256k1, U256};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use super::gf2_192::{Gf2_192, evaluate, interpolate};
use super::{
    CHALLENGE_LENGTH, Challenge, DH_TUPLE_OPCODE, DLOG_OPCODE, ELEMENT_LENGTH, Encoded, MAX_CHILDREN, Node,
    Proposition, SCALAR_LENGTH, TREE_BODY, TREE_HEADER, challenge, challenge_scalar, encode, length, push_length, xor,
};
use crate::error::{RngError, SigmaProverError};

/// Bytes of the seed [`prove`] draws: 32.
pub const SEED_LENGTH: usize = 32;

/// The prefix of the key every random value is drawn under.
const DOMAIN: &[u8] = b"dilf4s/sigma/prover/v2";

/// `q − 1`: a drawn scalar is 64 bytes reduced modulo it, plus one, so it lies in `[1, q)`.
const ORDER_MINUS_ONE: U256 = Secp256k1::ORDER.wrapping_sub(&U256::ONE);

/// Proves `proposition` for `message` from `secrets`, with a seed of [`SEED_LENGTH`] bytes drawn from `rng`
/// (section 7). The message must bind what the proof authorises, or the proof can be replayed.
pub fn prove<S: AsRef<[u8]>, R: CryptoRng + RngCore + ?Sized>(
    proposition: &Proposition,
    secrets: &[S],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, ProveError> {
    let mut seed = Zeroizing::new([0u8; SEED_LENGTH]);
    rng.try_fill_bytes(&mut *seed).map_err(ProveError::Randomness)?;
    Ok(prove_with_seed(proposition, secrets, message, &*seed)?)
}

/// [`prove`] of a proposition in its canonical form: a form that does not decode is `InvalidProposition`, holding the
/// decoding's refusal whole. It is decoded before anything is drawn from `rng`.
pub fn prove_value<S: AsRef<[u8]>, R: CryptoRng + RngCore + ?Sized>(
    proposition: &Value,
    secrets: &[S],
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, ProveError> {
    prove(&decoded(proposition)?, secrets, message, rng)
}

/// Why [`prove`] or [`prove_value`] gave no proof: the generator failed to give the seed (`Randomness`, holding its
/// error), or the prover refused (`Refused`, section 7).
pub type ProveError = RngError<SigmaProverError>;

/// Proves `proposition` for `message` from `secrets` under `seed` (section 7): the same arguments give the same proof.
/// In production the seed is [`SEED_LENGTH`] fresh random bytes ([`prove`] draws them); a seed of any length is
/// hashed, as the vectors' seeds are.
pub fn prove_with_seed<S: AsRef<[u8]>>(
    proposition: &Proposition,
    secrets: &[S],
    message: &[u8],
    seed: &[u8],
) -> Result<Vec<u8>, SigmaProverError> {
    let usable = Usable::of(secrets);
    let witnesses = Witnesses::of(&usable);
    // step 1: which nodes are real
    let planned = Plan::of(&proposition.nodes, |leaf| witnesses.of_leaf(leaf))
        .filter(|root| root.real)
        .ok_or(SigmaProverError::UnsatisfiedProposition)?
        .prune();
    let statement: Vec<u8> = proposition.nodes.iter().fold(Vec::new(), |mut out, node| {
        push_node(&mut out, node, &[]);
        out
    });
    let coins = Coins::new(seed, &usable, &statement, message);
    // step 2: simulated transcripts and real commitments
    let draft = real(planned, &mut Vec::new(), &coins)?;
    // step 3: the root challenge
    let mut transcript = Vec::new();
    push_transcript(&mut transcript, &draft);
    let root = challenge(&transcript, message);
    // steps 4 and 5: the challenges down the real nodes, the responses, and the proof's bytes (section 5)
    let mut proof = Vec::with_capacity(proposition.proof_length());
    answer(&mut proof, &draft, &root, true, &mut Vec::new(), &coins)?;
    Ok(proof)
}

/// [`prove_with_seed`] of a proposition in its canonical form, refused as [`prove_value`] refuses it.
pub fn prove_value_with_seed<S: AsRef<[u8]>>(
    proposition: &Value,
    secrets: &[S],
    message: &[u8],
    seed: &[u8],
) -> Result<Vec<u8>, SigmaProverError> {
    prove_with_seed(&decoded(proposition)?, secrets, message, seed)
}

/// The proposition a canonical form denotes, or the prover's refusal of it.
fn decoded(proposition: &Value) -> Result<Proposition, SigmaProverError> {
    Proposition::from_value(proposition).map_err(|error| SigmaProverError::InvalidProposition { error })
}

/// A secret as a scalar, when it is one in `[1, q)`: big-endian, of any length, leading zeros allowed. Its bytes are
/// read the same way whatever they hold; only whether it is usable is decided by a branch.
fn scalar_of(bytes: &[u8]) -> Option<Zeroizing<Scalar>> {
    let (high, low) = bytes.split_at_checked(bytes.len().saturating_sub(SCALAR_LENGTH))?;
    let mut wide = Zeroizing::new(FieldBytes::default());
    for (w, b) in wide.iter_mut().skip(SCALAR_LENGTH.saturating_sub(low.len())).zip(low) {
        *w = *b;
    }
    let high_is_zero = high.iter().fold(0u8, |acc, b| acc | b).ct_eq(&0);
    let scalar = Scalar::from_repr(*wide);
    let value = scalar.unwrap_or(Scalar::ZERO);
    let usable = high_is_zero & scalar.is_some() & !value.is_zero();
    Option::from(CtOption::new(value, usable)).map(Zeroizing::new)
}

/// Usable secrets per chunk: storage is allocated as usable secrets are found, never for secrets that are not.
const CHUNK: usize = 64;

/// The usable secrets in the order given, each copied once into a chunk that never grows past [`CHUNK`], so no
/// secret moves once copied; each chunk is wiped when dropped.
struct Usable(Vec<Zeroizing<Vec<Scalar>>>);

impl Usable {
    fn of<S: AsRef<[u8]>>(secrets: &[S]) -> Self {
        let mut chunks: Vec<Zeroizing<Vec<Scalar>>> = Vec::new();
        for w in secrets.iter().filter_map(|s| scalar_of(s.as_ref())) {
            if let Some(chunk) = chunks.last_mut().filter(|c| c.len() < CHUNK) {
                chunk.push(*w);
            } else {
                let mut chunk = Zeroizing::new(Vec::with_capacity(CHUNK));
                chunk.push(*w);
                chunks.push(chunk);
            }
        }
        Self(chunks)
    }

    fn iter(&self) -> impl Iterator<Item = &Scalar> {
        self.0.iter().flat_map(|chunk| chunk.iter())
    }

    /// How many there are.
    fn count(&self) -> usize {
        self.0.iter().map(|chunk| chunk.len()).fold(0, usize::saturating_add)
    }
}

/// Each leaf's witness among the usable secrets.
struct Witnesses<'s> {
    secrets: &'s Usable,
    /// Each secret's public key `w·G`, to the secret: one base multiplication per secret, not per secret per leaf.
    by_key: BTreeMap<Encoded, &'s Scalar>,
}

impl<'s> Witnesses<'s> {
    fn of(secrets: &'s Usable) -> Self {
        let by_key = secrets.iter().map(|w| (encode(&(ProjectivePoint::GENERATOR * w)), w)).collect();
        Self { secrets, by_key }
    }

    /// For `dlog(pk)` the secret `w` with `w·G = pk`; for `dhtuple(g, h, u, v)` the first with `w·g = u` and
    /// `w·h = v`. Below `q` each map from `w` is one to one, so at most one secret is either.
    fn of_leaf(&self, leaf: &Node) -> Option<&'s Scalar> {
        match leaf {
            Node::Dlog(pk) => self.by_key.get(&pk.bytes).copied(),
            Node::DhTuple(tuple) => {
                let [g, h, u, v] = &**tuple;
                self.secrets.iter().find(|w| {
                    ProjectivePoint::from(g.point) * **w == ProjectivePoint::from(u.point)
                        && ProjectivePoint::from(h.point) * **w == ProjectivePoint::from(v.point)
                })
            }
            Node::And(_) | Node::Or(_) | Node::Threshold { .. } => None,
        }
    }
}

// ---- step 1: which nodes are real

/// How many of a connective's `n` children must be real for it to be: all of an `and`'s, one of an `or`'s, `k` of a
/// threshold's. Under a real connective, exactly that many stay real.
fn quota(node: &Node, n: usize) -> usize {
    match node {
        Node::Or(_) => 1,
        Node::Threshold { k, .. } => usize::from(*k),
        Node::And(_) | Node::Dlog(_) | Node::DhTuple(_) => n,
    }
}

/// A node of the proposition, whether it is real, a real leaf's witness, and its children.
struct Plan<'a> {
    node: &'a Node,
    real: bool,
    witness: Option<&'a Scalar>,
    children: Vec<Plan<'a>>,
}

impl<'a> Plan<'a> {
    /// The pre-order nodes as a tree, each node real if the secrets satisfy it, built from the last node back: a
    /// connective takes the plans of its `n` children, which the nodes after it made. `None` for no nodes, which
    /// nothing satisfies.
    fn of(nodes: &'a [Node], witness: impl Fn(&Node) -> Option<&'a Scalar>) -> Option<Self> {
        // the plans no connective has taken yet, the next child last
        let mut made: Vec<Self> = Vec::new();
        for node in nodes.iter().rev() {
            let plan = match node {
                Node::Dlog(_) | Node::DhTuple(_) => {
                    let witness = witness(node);
                    Self { node, real: witness.is_some(), witness, children: Vec::new() }
                }
                Node::And(n) | Node::Or(n) | Node::Threshold { n, .. } => {
                    let taken = made.split_off(made.len().saturating_sub(usize::from(*n)));
                    let children: Vec<Self> = taken.into_iter().rev().collect();
                    let real = children.iter().filter(|c| c.real).count() >= quota(node, children.len());
                    Self { node, real, witness: None, children }
                }
            };
            made.push(plan);
        }
        made.pop()
    }

    /// Top-down: under a real node, its first [`quota`] real children stay real; every other subtree is simulated.
    fn prune(self) -> Self {
        if !self.real {
            return self.simulated();
        }
        let quota = quota(self.node, self.children.len());
        let mut kept = 0usize;
        let children = self
            .children
            .into_iter()
            .map(|child| {
                if child.real && kept < quota {
                    kept = kept.saturating_add(1);
                    child.prune()
                } else {
                    child.simulated()
                }
            })
            .collect();
        Self { children, ..self }
    }

    fn simulated(self) -> Self {
        Self {
            node: self.node,
            real: false,
            witness: None,
            children: self.children.into_iter().map(Self::simulated).collect(),
        }
    }
}

// ---- step 2: simulated transcripts and real commitments

/// What a random value is drawn for: its byte in the hash.
#[derive(Clone, Copy)]
enum Purpose {
    /// A real leaf's nonce `r`.
    Nonce,
    /// A simulated leaf's response `z`.
    Response,
    /// A simulated child's challenge: every child of a real node that is not real, and every child but the last of a
    /// simulated `or`.
    ChildChallenge,
    /// A simulated threshold's coefficient of degree 1 or more.
    Coefficient,
}

impl Purpose {
    const fn byte(self) -> u8 {
        match self {
            Self::Nonce => 0,
            Self::Response => 1,
            Self::ChildChallenge => 2,
            Self::Coefficient => 3,
        }
    }
}

/// A length or count in the key's input: 8 bytes, big-endian.
fn framing(n: usize) -> [u8; 8] {
    u64::try_from(n).unwrap_or(u64::MAX).to_be_bytes()
}

/// The randomness of one proof (section 7): `K = Blake2b-256(DOMAIN ‖ len(seed) ‖ seed ‖ count ‖ secrets ‖
/// len(statement) ‖ statement ‖ len(message) ‖ message)`, each length and the count of usable secrets 8 big-endian
/// bytes, each usable secret 32 big-endian bytes, in the order given, and the statement the transcript with no
/// commitments (section 4). The input reads back in one way only.
struct Coins(Zeroizing<[u8; 32]>);

impl Coins {
    fn new(seed: &[u8], secrets: &Usable, statement: &[u8], message: &[u8]) -> Self {
        let mut state = Blake2b256::start();
        Blake2b256::absorb(&mut state, DOMAIN);
        Blake2b256::absorb(&mut state, &framing(seed.len()));
        Blake2b256::absorb(&mut state, seed);
        Blake2b256::absorb(&mut state, &framing(secrets.count()));
        for w in secrets.iter() {
            Blake2b256::absorb(&mut state, &Zeroizing::new(w.to_bytes()));
        }
        for part in [statement, message] {
            Blake2b256::absorb(&mut state, &framing(part.len()));
            Blake2b256::absorb(&mut state, part);
        }
        Self(Zeroizing::new(Blake2b256::finish(state)))
    }

    /// `Blake2b-256(K ‖ purpose ‖ block ‖ path)`, each step of the node's path from the root 4 big-endian bytes.
    fn block(&self, path: &[u32], purpose: Purpose, block: u8) -> Zeroizing<[u8; 32]> {
        let mut state = Blake2b256::start();
        Blake2b256::absorb(&mut state, &*self.0);
        Blake2b256::absorb(&mut state, &[purpose.byte(), block]);
        for step in path {
            Blake2b256::absorb(&mut state, &step.to_be_bytes());
        }
        Zeroizing::new(Blake2b256::finish(state))
    }

    /// A scalar in `[1, q)`: blocks 0 and 1 as one 64-byte big-endian integer, modulo `q − 1`, plus one.
    fn scalar(&self, path: &[u32], purpose: Purpose) -> Zeroizing<Scalar> {
        let (high, low) = (self.block(path, purpose, 0), self.block(path, purpose, 1));
        let low = Zeroizing::new(U256::from_be_byte_array(FieldBytes::from(*low)));
        let high = Zeroizing::new(U256::from_be_byte_array(FieldBytes::from(*high)));
        let remainder = Zeroizing::new(U256::const_rem_wide((*low, *high), &ORDER_MINUS_ONE).0);
        Zeroizing::new(Scalar::reduce(remainder.wrapping_add(&U256::ONE)))
    }

    /// A challenge: block 0's first 24 bytes.
    fn challenge(&self, path: &[u32], purpose: Purpose) -> Challenge {
        let mut out = [0u8; CHALLENGE_LENGTH];
        for (o, b) in out.iter_mut().zip(self.block(path, purpose, 0).iter()) {
            *o = *b;
        }
        out
    }
}

/// A node after step 2: a real leaf with its witness and commitment; a simulated leaf with its challenge,
/// response and commitment; a real connective; or a simulated one with its challenge, its polynomial's coefficients
/// of degree 1 and up (a threshold's; none for `and` and `or`), and its children.
enum Draft<'a> {
    RealLeaf { node: &'a Node, w: &'a Scalar, commitment: Vec<u8> },
    SimLeaf { node: &'a Node, e: Challenge, z: Scalar, commitment: Vec<u8> },
    RealNode { node: &'a Node, children: Vec<Draft<'a>> },
    SimNode { node: &'a Node, e: Challenge, higher: Vec<Gf2_192>, children: Vec<Draft<'a>> },
}

impl Draft<'_> {
    /// A simulated node's own challenge; a real node's comes from its parent.
    const fn challenge(&self) -> Option<&Challenge> {
        match self {
            Self::SimLeaf { e, .. } | Self::SimNode { e, .. } => Some(e),
            Self::RealLeaf { .. } | Self::RealNode { .. } => None,
        }
    }
}

/// Each child with its evaluation point `1..=n` (section 5), as the reference numbers them: a connective has at most
/// [`MAX_CHILDREN`], one per nonzero byte.
fn numbered<T>(children: impl ExactSizeIterator<Item = T>) -> Result<Vec<(u8, T)>, SigmaProverError> {
    if children.len() > MAX_CHILDREN {
        return Err(SigmaProverError::InvalidChildren { actual: length(children.len()), limit: length(MAX_CHILDREN) });
    }
    Ok((1..=u8::MAX).zip(children).collect())
}

/// A real subtree: a leaf's nonce and commitment, and a connective's real children recursively, its simulated ones
/// each with a challenge drawn for it.
fn real<'a>(plan: Plan<'a>, path: &mut Vec<u32>, coins: &Coins) -> Result<Draft<'a>, SigmaProverError> {
    let Plan { node, real: satisfied, witness, children } = plan;
    match node {
        Node::Dlog(_) => {
            let w = invariant::witness(path, witness)?;
            let r = coins.scalar(path, Purpose::Nonce);
            let commitment = encode(&(ProjectivePoint::GENERATOR * *r)).to_vec();
            Ok(Draft::RealLeaf { node, w, commitment })
        }
        Node::DhTuple(tuple) => {
            let w = invariant::witness(path, witness)?;
            let r = coins.scalar(path, Purpose::Nonce);
            let [g, h, _, _] = &**tuple;
            let commitment =
                [encode(&(ProjectivePoint::from(g.point) * *r)), encode(&(ProjectivePoint::from(h.point) * *r))]
                    .concat();
            Ok(Draft::RealLeaf { node, w, commitment })
        }
        Node::And(_) | Node::Or(_) | Node::Threshold { .. } => {
            let flags: Vec<bool> = children.iter().map(|c| c.real).collect();
            invariant::real_node(node, path, satisfied, &flags)?;
            let mut drafts = Vec::with_capacity(children.len());
            for (i, child) in (0u32..).zip(children) {
                path.push(i);
                let draft = if child.real {
                    real(child, path, coins)
                } else {
                    let e = coins.challenge(path, Purpose::ChildChallenge);
                    simulate(child, e, path, coins)
                };
                path.pop();
                drafts.push(draft?);
            }
            Ok(Draft::RealNode { node, children: drafts })
        }
    }
}

/// A simulated subtree whose challenge is `e`: split down as the verifier splits it, by XOR under an `or` and by a
/// random polynomial with `e` at 0 under a threshold; each leaf with a random response and the commitment they imply.
fn simulate<'a>(
    plan: Plan<'a>,
    e: Challenge,
    path: &mut Vec<u32>,
    coins: &Coins,
) -> Result<Draft<'a>, SigmaProverError> {
    let Plan { node, children, .. } = plan;
    let (higher, own): (Vec<Gf2_192>, Vec<Challenge>) = match node {
        Node::Dlog(_) | Node::DhTuple(_) => {
            let z = *coins.scalar(path, Purpose::Response);
            let commitment = simulated_commitment(node, &e, &z);
            return Ok(Draft::SimLeaf { node, e, z, commitment });
        }
        Node::And(_) => (Vec::new(), children.iter().map(|_| e).collect()),
        Node::Or(_) => {
            // every child but the last draws its challenge; the last is the XOR of the node's and theirs
            let mut rest = e;
            let mut own = Vec::with_capacity(children.len());
            for i in (0u32..).take(children.len().saturating_sub(1)) {
                path.push(i);
                let c = coins.challenge(path, Purpose::ChildChallenge);
                path.pop();
                rest = xor(&rest, &c);
                own.push(c);
            }
            own.push(rest);
            (Vec::new(), own)
        }
        Node::Threshold { k, n } => {
            // Q's coefficients of degree 1 to n − k, each drawn at the node's path extended by its degree
            let mut higher = Vec::with_capacity(usize::from(n.saturating_sub(*k)));
            for degree in 1..=u32::from(n.saturating_sub(*k)) {
                path.push(degree);
                higher.push(Gf2_192::from_bytes(&coins.challenge(path, Purpose::Coefficient)));
                path.pop();
            }
            let q: Vec<Gf2_192> = core::iter::once(Gf2_192::from_bytes(&e)).chain(higher.iter().copied()).collect();
            let own = numbered(children.iter())?.into_iter().map(|(x, _)| evaluate(&q, x).to_bytes()).collect();
            (higher, own)
        }
    };
    let mut drafts = Vec::with_capacity(children.len());
    for ((i, child), ce) in (0u32..).zip(children).zip(own) {
        path.push(i);
        let draft = simulate(child, ce, path, coins);
        path.pop();
        drafts.push(draft?);
    }
    Ok(Draft::SimNode { node, e, higher, children: drafts })
}

/// A simulated leaf's commitment from its challenge `e` and response `z` (section 2): `z·G − e·pk`, or
/// `z·g − e·u ‖ z·h − e·v`.
fn simulated_commitment(leaf: &Node, e: &Challenge, z: &Scalar) -> Vec<u8> {
    let c = challenge_scalar(e);
    match leaf {
        Node::Dlog(pk) => encode(&(ProjectivePoint::GENERATOR * z - ProjectivePoint::from(pk.point) * c)).to_vec(),
        Node::DhTuple(tuple) => {
            let [g, h, u, v] = &**tuple;
            let a = ProjectivePoint::from(g.point) * z - ProjectivePoint::from(u.point) * c;
            let b = ProjectivePoint::from(h.point) * z - ProjectivePoint::from(v.point) * c;
            [encode(&a), encode(&b)].concat()
        }
        Node::And(_) | Node::Or(_) | Node::Threshold { .. } => Vec::new(),
    }
}

// ---- step 3: the transcript (section 4)

/// A node's own transcript bytes, before its children's: a connective's header, or a leaf's statement with its
/// `commitment` (none in the statement the randomness is drawn under).
fn push_node(out: &mut Vec<u8>, node: &Node, commitment: &[u8]) {
    let (opcode, points) = match node {
        Node::Dlog(pk) => (DLOG_OPCODE, core::slice::from_ref(&**pk)),
        Node::DhTuple(tuple) => (DH_TUPLE_OPCODE, tuple.as_slice()),
        Node::And(n) => return push_header(out, &[0x00, 0x00], *n),
        Node::Or(n) => return push_header(out, &[0x00, 0x01], *n),
        Node::Threshold { k, n } => return push_header(out, &[0x00, 0x02, *k], *n),
    };
    out.push(0x01);
    let statement = points
        .len()
        .saturating_mul(ELEMENT_LENGTH)
        .saturating_add(TREE_HEADER.len().saturating_add(1).saturating_add(TREE_BODY.len()));
    push_length(out, statement);
    out.extend_from_slice(&TREE_HEADER);
    out.push(opcode);
    for p in points {
        out.extend_from_slice(&p.bytes);
    }
    out.extend_from_slice(&TREE_BODY);
    push_length(out, commitment.len());
    out.extend_from_slice(commitment);
}

fn push_header(out: &mut Vec<u8>, header: &[u8], n: u8) {
    out.extend_from_slice(header);
    push_length(out, usize::from(n));
}

/// The transcript in pre-order, every leaf with its commitment.
fn push_transcript(out: &mut Vec<u8>, draft: &Draft<'_>) {
    match draft {
        Draft::RealLeaf { node, commitment, .. } | Draft::SimLeaf { node, commitment, .. } => {
            push_node(out, node, commitment);
        }
        Draft::RealNode { node, children } | Draft::SimNode { node, children, .. } => {
            push_node(out, node, &[]);
            for child in children {
                push_transcript(out, child);
            }
        }
    }
}

// ---- steps 4 and 5: the challenges down the real nodes, the responses, the proof

/// The proof's bytes for `draft`, whose challenge is `e` (section 5): the challenge itself when the parent cannot
/// compute it (`with_challenge`), then a leaf's response, or a connective's coefficients and children. A real `or`
/// gives its real child the XOR of `e` and its simulated children's challenges; a real threshold interpolates `Q`
/// through `e` at 0 and its simulated children's challenges. A real leaf's nonce is drawn again at its `path`.
fn answer(
    out: &mut Vec<u8>,
    draft: &Draft<'_>,
    e: &Challenge,
    with_challenge: bool,
    path: &mut Vec<u32>,
    coins: &Coins,
) -> Result<(), SigmaProverError> {
    let own = draft.challenge().unwrap_or(e);
    if with_challenge {
        out.extend_from_slice(own);
    }
    match draft {
        Draft::SimLeaf { z, .. } => out.extend_from_slice(&z.to_bytes()),
        Draft::RealLeaf { w, .. } => {
            let r = coins.scalar(path, Purpose::Nonce);
            let z = Zeroizing::new(*r + challenge_scalar(own) * **w);
            out.extend_from_slice(&z.to_bytes());
        }
        Draft::SimNode { node, higher, children, .. } => {
            for c in higher {
                out.extend_from_slice(&c.to_bytes());
            }
            for ((index, i), child) in (0usize..).zip(0u32..).zip(children) {
                let ce = invariant::simulated_challenge(index, child.challenge())?;
                path.push(i);
                let answered = answer(out, child, ce, splits_by_xor(node, index, children.len()), path, coins);
                path.pop();
                answered?;
            }
        }
        Draft::RealNode { node, children } => match node {
            Node::Threshold { .. } => {
                let numbered = numbered(children.iter())?;
                let simulated: Vec<(u8, Gf2_192)> = numbered
                    .iter()
                    .filter_map(|(x, c)| c.challenge().map(|ce| (*x, Gf2_192::from_bytes(ce))))
                    .collect();
                let q = interpolate(Gf2_192::from_bytes(own), &simulated);
                for c in q.iter().skip(1) {
                    out.extend_from_slice(&c.to_bytes());
                }
                for (i, (x, child)) in (0u32..).zip(numbered) {
                    let ce = child.challenge().copied().unwrap_or_else(|| evaluate(&q, x).to_bytes());
                    path.push(i);
                    let answered = answer(out, child, &ce, false, path, coins);
                    path.pop();
                    answered?;
                }
            }
            Node::Or(_) | Node::And(_) | Node::Dlog(_) | Node::DhTuple(_) => {
                // an `or`'s real child takes what its simulated siblings leave; an `and`'s children take the node's
                let rest = match node {
                    Node::Or(_) => children.iter().filter_map(Draft::challenge).fold(*own, |acc, c| xor(&acc, c)),
                    Node::And(_) | Node::Threshold { .. } | Node::Dlog(_) | Node::DhTuple(_) => *own,
                };
                for ((index, i), child) in (0usize..).zip(0u32..).zip(children) {
                    let ce = child.challenge().unwrap_or(&rest);
                    path.push(i);
                    let answered = answer(out, child, ce, splits_by_xor(node, index, children.len()), path, coins);
                    path.pop();
                    answered?;
                }
            }
        },
    }
    Ok(())
}

/// Whether the proof holds the challenge of child `index` of `n`: every child of an `or` but the last.
fn splits_by_xor(node: &Node, index: usize, n: usize) -> bool {
    matches!(node, Node::Or(_)) && index.saturating_add(1) < n
}

/// The reference's checks of its own state (`SigmaProver.Invariants`), each a typed refusal.
mod invariant {
    use k256::Scalar;

    use super::{Challenge, Node, SigmaProverError, quota};

    /// A real leaf's witness.
    pub(super) fn witness<'a>(path: &[u32], witness: Option<&'a Scalar>) -> Result<&'a Scalar, SigmaProverError> {
        witness.ok_or_else(|| SigmaProverError::MissingWitness { path: path.to_vec() })
    }

    /// A real connective is satisfied, with exactly its [`quota`] of real children.
    pub(super) fn real_node(
        node: &Node,
        path: &[u32],
        satisfied: bool,
        real_children: &[bool],
    ) -> Result<(), SigmaProverError> {
        if !satisfied {
            return Err(SigmaProverError::ExpectedRealNode { path: path.to_vec() });
        }
        let expected = quota(node, real_children.len());
        let actual = real_children.iter().filter(|r| **r).count();
        if actual == expected {
            return Ok(());
        }
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        Err(SigmaProverError::InvalidRealChildCount {
            path: path.to_vec(),
            expected: count(expected),
            actual: count(actual),
        })
    }

    /// A simulated connective's child is simulated, with its own challenge.
    pub(super) fn simulated_challenge(
        index: usize,
        challenge: Option<&Challenge>,
    ) -> Result<&Challenge, SigmaProverError> {
        challenge.ok_or(SigmaProverError::UnexpectedRealChild { index: u32::try_from(index).unwrap_or(u32::MAX) })
    }

    #[cfg(test)]
    mod tests {
        use alloc::vec;

        use super::*;

        /// Each check gives its exact refusal, with the node's path, the counts or the child's index.
        #[test]
        fn each_state_check_retains_its_exact_refusal() {
            let path = [1, 2];
            let (and, or, two_of_three) = (Node::And(2), Node::Or(2), Node::Threshold { k: 2, n: 3 });
            let count =
                |expected, actual| Err(SigmaProverError::InvalidRealChildCount { path: vec![1, 2], expected, actual });
            assert_eq!(witness(&path, None), Err(SigmaProverError::MissingWitness { path: vec![1, 2] }));
            assert_eq!(witness(&path, Some(&Scalar::ONE)), Ok(&Scalar::ONE));
            assert_eq!(
                real_node(&or, &path, false, &[false, false]),
                Err(SigmaProverError::ExpectedRealNode { path: vec![1, 2] })
            );
            assert_eq!(real_node(&or, &path, true, &[false, false]), count(1, 0));
            assert_eq!(real_node(&or, &path, true, &[true, true]), count(1, 2));
            assert_eq!(real_node(&two_of_three, &path, true, &[true, false, false]), count(2, 1));
            assert_eq!(real_node(&two_of_three, &path, true, &[true, true, true]), count(2, 3));
            assert_eq!(real_node(&and, &path, true, &[true, false]), count(2, 1));
            assert_eq!(real_node(&or, &path, true, &[true, false]), Ok(()));
            assert_eq!(real_node(&two_of_three, &path, true, &[true, true, false]), Ok(()));
            assert_eq!(real_node(&and, &path, true, &[true, true]), Ok(()));
            assert_eq!(simulated_challenge(3, None), Err(SigmaProverError::UnexpectedRealChild { index: 3 }));
            assert_eq!(simulated_challenge(3, Some(&[7; 24])), Ok(&[7; 24]));
        }
    }
}

#[cfg(test)]
mod usable_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{CHUNK, Usable};

    /// Storage is taken only for usable secrets, a chunk of [`CHUNK`] at a time, never for the secrets given.
    #[test]
    fn storage_follows_the_usable_secrets_not_the_input() {
        let capacity = |u: &Usable| u.0.iter().map(|c| c.capacity()).collect::<Vec<_>>();
        let none = Usable::of(&[[0u8; 0]; 1 << 16]);
        assert_eq!(capacity(&none), Vec::<usize>::new(), "no usable secret, no storage");
        assert_eq!(none.0.capacity(), 0, "not even for the chunks' list");
        let mut given = vec![vec![0u8; 3]; 1 << 12];
        given.extend((1..=65u8).map(|w| vec![w]));
        let some = Usable::of(&given);
        assert_eq!(capacity(&some), [CHUNK, CHUNK], "65 usable secrets in two chunks");
        let alone: Vec<Vec<u8>> = (1..=65u8).map(|w| vec![w]).collect();
        assert_eq!(some.0.capacity(), Usable::of(&alone).0.capacity(), "the chunks' list as for the 65 alone");
        assert_eq!(some.iter().count(), 65);
        assert!(some.iter().zip(1..=65u64).all(|(w, i)| *w == k256::Scalar::from(i)), "in the order given");
    }
}
