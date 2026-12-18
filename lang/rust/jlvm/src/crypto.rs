//! The cryptographic operations (`CryptoOps.scala`, `ZkOps.scala`, `ProofOps.scala`): the JLVM's own argument checks,
//! and the seam to a [`CryptoBackend`] that does the cryptography.
//!
//! The JLVM checks what needs no cryptographic library: arity, kinds, fixed widths, canonical BN254 scalars, Merkle
//! tree heads, trie key modes and key lengths, and the Merkle profile. The backend decodes keys, signatures,
//! propositions and proofs, and verifies. Cheap checks come first (`conformance.md` section 5, "Decoding order"): every
//! argument's kind is checked, in argument order, before the backend decodes any of them (a sigma proposition, a Merkle
//! proof), as the reference checks them, so the first error is the same. Every backend failure is a `Crypto` error.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use dilf4s_core::{BigInt, Value};
use dilf4s_proofs::MAX_PROOF_WEIGHT;
use dilf4s_proofs::merkle::MerkleError;
use dilf4s_proofs::poseidon::PoseidonError;
use dilf4s_proofs::poseidon::merkle::PoseidonMerkleError;
use dilf4s_proofs::trie::{TrieError, TrieKeyReason};
use num_bigint::Sign;
use num_traits::{Signed, ToPrimitive};

use crate::error::{
    ArgumentCount, CryptoCause, CryptoReason, DomainReason, JlvmError, Raise, Role, TreeHead, TypeReason, ValueKind,
};
use crate::op::Op;
use crate::values;

type Result<T> = core::result::Result<T, JlvmError>;

/// Why a backend refused its input: malformed cryptographic input (a well-formed proof that does not verify is
/// `false`, not a failure). Reported as a `Crypto` error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoFailure {
    /// The cryptographic family's typed refusal (the `Crypto` error's `cause`), boxed: a family's refusal is large and
    /// rare, and a backend's every result carries this type.
    Refused(Box<CryptoCause>),
    /// `ecrecover`'s signature recovers no key.
    NoRecoveredKey,
}

impl CryptoFailure {
    /// A failure a family's typed refusal caused.
    pub fn of(cause: CryptoCause) -> Self {
        Self::Refused(Box::new(cause))
    }

    /// The family's typed refusal, when one refused.
    pub fn cause(&self) -> Option<&CryptoCause> {
        match self {
            Self::Refused(c) => Some(c),
            Self::NoRecoveredKey => None,
        }
    }
}

impl CryptoFailure {
    /// The `Crypto` reason of this failure, a refusal of the argument `role`.
    pub fn about(self, role: Role) -> CryptoReason {
        match self {
            Self::Refused(cause) => CryptoReason::Refused { cause, role },
            Self::NoRecoveredKey => CryptoReason::NoRecoveredKey,
        }
    }
}

impl From<CryptoFailure> for CryptoReason {
    fn from(f: CryptoFailure) -> Self {
        f.about(Role::Argument)
    }
}

impl fmt::Display for CryptoFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        CryptoReason::from(self.clone()).fmt(f)
    }
}

impl core::error::Error for CryptoFailure {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Refused(c) => Some(crate::error::family_error(c)),
            Self::NoRecoveredKey => None,
        }
    }
}

/// A trie key mode (`trie.md` section 1), already validated by the JLVM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMode {
    /// Keys of exactly this many bytes, `1..=1024`.
    Fixed(u32),
    /// Keys of at most this many bytes, `0..=65535`.
    Variable(u32),
}

/// The largest fixed key width.
pub const MAX_FIXED_KEY_BYTES: u32 = dilf4s_core::generated::limits::as_u32::TRIE_MAX_FIXED_KEY_BYTES;
/// The largest variable key limit.
pub const MAX_VARIABLE_KEY_BYTES: u32 = dilf4s_core::generated::limits::as_u32::TRIE_MAX_VARIABLE_KEY_BYTES;

impl KeyMode {
    /// `fixed(bytes)`, refused with the trie's key reason alone (`KeyMode.fixedWidth`): a length outside
    /// `1..=`[`MAX_FIXED_KEY_BYTES`] is `FixedWidth`.
    pub fn fixed_width(bytes: i64) -> core::result::Result<Self, TrieKeyReason> {
        u32::try_from(bytes)
            .ok()
            .filter(|b| (1..=MAX_FIXED_KEY_BYTES).contains(b))
            .map(Self::Fixed)
            .ok_or(TrieKeyReason::FixedWidth { maximum: u64::from(MAX_FIXED_KEY_BYTES) })
    }

    /// `variable(maxBytes)`, refused with the trie's key reason alone (`KeyMode.variableWidth`): a limit outside
    /// `0..=`[`MAX_VARIABLE_KEY_BYTES`] is `VariableWidth`.
    pub fn variable_width(max_bytes: i64) -> core::result::Result<Self, TrieKeyReason> {
        u32::try_from(max_bytes)
            .ok()
            .filter(|b| *b <= MAX_VARIABLE_KEY_BYTES)
            .map(Self::Variable)
            .ok_or(TrieKeyReason::VariableWidth { maximum: u64::from(MAX_VARIABLE_KEY_BYTES) })
    }

    /// A key the mode admits, or the trie's refusal of its length, as the reference's `KeyMode.path` makes it.
    fn check(self, key: &[u8]) -> core::result::Result<(), TrieKeyReason> {
        let actual = u64::try_from(key.len()).unwrap_or(u64::MAX);
        match self {
            Self::Fixed(b) if actual != u64::from(b) => Err(TrieKeyReason::FixedLength { bytes: u64::from(b), actual }),
            Self::Variable(max) if actual > u64::from(max) => {
                Err(TrieKeyReason::VariableLength { max_bytes: u64::from(max), actual })
            }
            Self::Fixed(_) | Self::Variable(_) => Ok(()),
        }
    }
}

/// The Merkle hashing profile (`merkle.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MerkleProfile {
    /// dilf4s's tagged hashing; leaves are value commitments.
    Tagged,
    /// RFC 6962 hashing; leaves are raw bytes.
    Rfc6962,
}

/// A Merkle leaf under its profile: the JLVM has checked an RFC 6962 leaf is bytes, so a backend cannot be handed one
/// that is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MerkleLeaf<'v> {
    /// Any value, committed by `commit(v)` ([`MerkleProfile::Tagged`]).
    Tagged(&'v Value),
    /// Bytes, hashed raw ([`MerkleProfile::Rfc6962`]).
    Rfc6962(&'v [u8]),
}

/// A claimed trie entry: the key and the value it commits to.
pub type TrieEntry<'v> = (&'v [u8], &'v Value);

/// The cryptography behind the JLVM's cryptographic operations. Each method receives arguments the JLVM has already
/// checked as documented, and returns `Err` for malformed input, `Ok(false)` (or `Ok(None)`) for a well-formed input that
/// does not verify. A signature verification refuses several faults in `signing.md` section 1's order: the key's, the
/// message's and the signature's widths, then the key's point, then the signature's rules.
pub trait CryptoBackend {
    /// Ed25519 under ZIP-215: a 32-byte key and a 64-byte signature, decoded and verified.
    fn ed25519_verify(&self, key: &[u8], message: &[u8], signature: &[u8])
    -> core::result::Result<bool, CryptoFailure>;
    /// Ed25519 under strict rules (canonical `A` and `R`, neither of small order): the key decoded under ZIP-215, the
    /// signature under those rules, then verified.
    fn ed25519_verify_strict(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> core::result::Result<bool, CryptoFailure>;
    /// ECDSA over secp256k1 (SHA-256 of the message, compact low-S): the key and signature decoded, then verified.
    fn secp256k1_verify(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> core::result::Result<bool, CryptoFailure>;
    /// BLS12-381 minimal-pubkey-size: the key and signature decoded, then verified.
    fn bls_verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> core::result::Result<bool, CryptoFailure>;
    /// BIP-340: the message is 32 bytes; the key and signature decoded, then verified.
    fn bip340_verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> core::result::Result<bool, CryptoFailure>;
    /// Fast aggregate BLS verification: every key's width in order and the signature's, then every key's point in
    /// order, then the signature's rules, then verify (`conformance.md` section 5).
    fn bls_aggregate_verify(
        &self,
        keys: &[&[u8]],
        message: &[u8],
        signature: &[u8],
    ) -> core::result::Result<bool, CryptoFailure>;
    /// Ethereum's signer recovery: the 20-byte address; a signature that recovers no key is a failure.
    fn ecrecover(&self, digest: &[u8], signature: &[u8]) -> core::result::Result<Vec<u8>, CryptoFailure>;
    /// A one-leaf `dlog` sigma proof (Ergo's P2PK signature): decode the 33-byte key, then verify.
    fn schnorr_verify(&self, key: &[u8], message: &[u8], proof: &[u8]) -> core::result::Result<bool, CryptoFailure>;
    /// Decodes a sigma proposition (`sigma.md` section 3) and verifies a proof of it, once the JLVM has checked that
    /// the proof and the message are bytes.
    fn sigma_verify(
        &self,
        proposition: &Value,
        proof: &[u8],
        message: &[u8],
    ) -> core::result::Result<bool, CryptoFailure>;
    /// Poseidon over BN254 of 1 to 4 canonical 32-byte field elements: the 32-byte digest.
    fn poseidon(&self, inputs: &[&[u8]]) -> core::result::Result<Vec<u8>, CryptoFailure>;
    /// A Poseidon Merkle inclusion proof (canonical field elements, root-first) in a tree of the program's `depth`
    /// (`1..=256`, which the JLVM has checked the siblings number and the index against): an index out of range for the
    /// depth is a failure, refused before any element is decoded.
    fn pmt_verify(
        &self,
        root: &[u8],
        leaf: &[u8],
        index: &BigInt,
        siblings: &[&[u8]],
        depth: usize,
    ) -> core::result::Result<bool, CryptoFailure>;
    /// An SP1 Groth16 proof against a 32-byte program verifying key.
    fn groth16_verify(
        &self,
        vkey: &[u8],
        public_values: &[u8],
        proof: &[u8],
    ) -> core::result::Result<bool, CryptoFailure>;
    /// ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381) with a 32-byte key and an 80-byte proof: `Some(beta)` when valid.
    fn ecvrf_verify(
        &self,
        key: &[u8],
        alpha: &[u8],
        proof: &[u8],
    ) -> core::result::Result<Option<Vec<u8>>, CryptoFailure>;
    /// EIP-196 addition of two 64-byte G1 points.
    fn bn254_add(&self, a: &[u8], b: &[u8]) -> core::result::Result<Vec<u8>, CryptoFailure>;
    /// EIP-196 multiplication of a 64-byte G1 point by a 32-byte scalar.
    fn bn254_mul(&self, point: &[u8], scalar: &[u8]) -> core::result::Result<Vec<u8>, CryptoFailure>;
    /// EIP-197 pairing check over (64-byte G1, 128-byte G2) pairs, at most 64; no pairs is true.
    fn bn254_pairing(&self, pairs: &[(&[u8], &[u8])]) -> core::result::Result<bool, CryptoFailure>;
    /// Decodes a Merkle inclusion proof (`merkle-inclusion`), returning the tree size it claims.
    fn merkle_inclusion_size(&self, proof: &Value) -> core::result::Result<u64, CryptoFailure>;
    /// Verifies a decoded Merkle inclusion proof of a leaf against a 32-byte root; a proof of something else is
    /// `false`. The leaf's profile is the hashing's ([`MerkleLeaf`]).
    fn merkle_inclusion_verify(
        &self,
        root: &[u8],
        leaf: MerkleLeaf<'_>,
        proof: &Value,
    ) -> core::result::Result<bool, CryptoFailure>;
    /// Decodes a Merkle consistency proof (`merkle-consistency`), returning the old and new sizes it claims.
    fn merkle_consistency_sizes(&self, proof: &Value) -> core::result::Result<(u64, u64), CryptoFailure>;
    /// Verifies a decoded Merkle consistency proof between two 32-byte roots.
    fn merkle_consistency_verify(
        &self,
        profile: MerkleProfile,
        old_root: &[u8],
        new_root: &[u8],
        proof: &Value,
    ) -> core::result::Result<bool, CryptoFailure>;
    /// A trie proof (`trie-proof`) of `key`'s value (`None` claims absence) under a 32-byte root. A proof of another
    /// root is `false`; a proof that does not cover the key is a failure.
    fn trie_verify(
        &self,
        mode: KeyMode,
        root: &[u8],
        key: &[u8],
        value: Option<&Value>,
        proof: &Value,
    ) -> core::result::Result<bool, CryptoFailure>;
    /// Whether `entries` (in key order) are exactly the trie's entries under `prefix`.
    fn trie_prefix_verify(
        &self,
        mode: KeyMode,
        root: &[u8],
        prefix: &[u8],
        entries: &[TrieEntry<'_>],
        proof: &Value,
    ) -> core::result::Result<bool, CryptoFailure>;
    /// Whether `entries` (in key order) are exactly the trie's entries in `[from, until)` (`until` `None` is
    /// unbounded).
    fn trie_range_verify(
        &self,
        mode: KeyMode,
        root: &[u8],
        from: &[u8],
        until: Option<&[u8]>,
        entries: &[TrieEntry<'_>],
        proof: &Value,
    ) -> core::result::Result<bool, CryptoFailure>;
}

// ------------------------------------------------------------------------------------------------ dispatch

/// The BN254 scalar field modulus `r`.
const BN254_R: &str = "21888242871839275222246405745257275088548364400416034343698204186575808495617";
/// The most pairs `bn254_pairing` accepts.
const MAX_PAIRS: usize = dilf4s_core::generated::limits::as_usize::JLVM_MAX_PAIRS;
/// The deepest Poseidon Merkle tree `pmt_verify` accepts, and so the most siblings.
const MAX_PMT_DEPTH: usize = dilf4s_core::generated::limits::as_usize::POSEIDON_MAX_DEPTH;
/// The most inputs `poseidon` accepts.
const MAX_POSEIDON_INPUTS: usize = dilf4s_core::generated::limits::as_usize::POSEIDON_MAX_INPUTS;
const FIELD_BYTES: usize = 32;
const G1_BYTES: usize = 64;
const G2_BYTES: usize = 128;
const VRF_KEY_BYTES: usize = 32;
const VRF_PROOF_BYTES: usize = 80;

/// Runs cryptographic operation `op` on its evaluated arguments.
#[allow(clippy::too_many_lines, reason = "one arm per operation")]
pub(crate) fn apply(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let fail = |e: CryptoFailure| JlvmError::crypto(op, e.into());
    match op {
        Op::Ed25519Verify => {
            triple(op, args).and_then(|(k, m, s)| backend.ed25519_verify(k, m, s).map(Value::Bool).map_err(fail))
        }
        Op::Ed25519VerifyStrict => {
            triple(op, args).and_then(|(k, m, s)| backend.ed25519_verify_strict(k, m, s).map(Value::Bool).map_err(fail))
        }
        Op::Secp256k1Verify => {
            triple(op, args).and_then(|(k, m, s)| backend.secp256k1_verify(k, m, s).map(Value::Bool).map_err(fail))
        }
        Op::BlsVerify => {
            triple(op, args).and_then(|(k, m, s)| backend.bls_verify(k, m, s).map(Value::Bool).map_err(fail))
        }
        Op::Bip340Verify => {
            triple(op, args).and_then(|(k, m, s)| backend.bip340_verify(k, m, s).map(Value::Bool).map_err(fail))
        }
        Op::SchnorrVerify => {
            triple(op, args).and_then(|(k, m, s)| backend.schnorr_verify(k, m, s).map(Value::Bool).map_err(fail))
        }
        Op::Ecrecover => match args {
            [d, s] => {
                let digest = bytes(op, d)?;
                let sig = bytes(op, s)?;
                backend.ecrecover(digest, sig).map(Value::bytes).map_err(fail)
            }
            _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(2), args.len())),
        },
        Op::SigmaVerify => match args {
            [p, proof, message] => {
                // cheap checks first: the proof's and the message's kinds, O(1), before the proposition is decoded
                let pf = bytes(op, proof)?;
                let m = bytes(op, message)?;
                backend.sigma_verify(p, pf, m).map(Value::Bool).map_err(fail)
            }
            _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(3), args.len())),
        },
        Op::BlsAggregateVerify => match args {
            [Value::Array(ks), m, s] => {
                let keys = ks.items().iter().map(|k| bytes(op, k)).collect::<Result<Vec<_>>>()?;
                let msg = bytes(op, m)?;
                let sig = bytes(op, s)?;
                backend.bls_aggregate_verify(&keys, msg, sig).map(Value::Bool).map_err(fail)
            }
            [other, _, _] => Err(JlvmError::expected(op, Role::Keys, &[ValueKind::Array], other)),
            _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(3), args.len())),
        },
        Op::Poseidon => poseidon(backend, op, args),
        Op::PmtVerify => pmt(backend, op, args),
        Op::Groth16Verify => match args {
            [vkey, public, proof] => {
                let k = sized(op, Role::Vkey, vkey, FIELD_BYTES)?;
                let p = role_bytes(op, Role::PublicValues, public)?;
                let pf = role_bytes(op, Role::Proof, proof)?;
                backend.groth16_verify(k, p, pf).map(Value::Bool).map_err(fail)
            }
            _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(3), args.len())),
        },
        Op::EcvrfVerify => match args {
            [pk, alpha, proof] => {
                let k = sized(op, Role::PublicKey, pk, VRF_KEY_BYTES)?;
                let a = role_bytes(op, Role::Alpha, alpha)?;
                let pf = sized(op, Role::Proof, proof, VRF_PROOF_BYTES)?;
                match backend.ecvrf_verify(k, a, pf).map_err(fail)? {
                    Some(beta) => values::map(
                        op,
                        alloc::vec![
                            (String::from("valid"), Value::Bool(true)),
                            (String::from("beta"), Value::bytes(beta))
                        ],
                    ),
                    None => values::map(op, alloc::vec![(String::from("valid"), Value::Bool(false))]),
                }
            }
            _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(3), args.len())),
        },
        Op::Bn254Add => match args {
            [a, b] => {
                let x = sized(op, Role::A, a, G1_BYTES)?;
                let y = sized(op, Role::B, b, G1_BYTES)?;
                let sum = backend.bn254_add(x, y).map_err(|e| JlvmError::crypto(op, e.about(Role::Sum)))?;
                values::bounded(op, Value::bytes(sum))
            }
            _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(2), args.len())),
        },
        Op::Bn254Mul => match args {
            [p, s] => {
                let x = sized(op, Role::Point, p, G1_BYTES)?;
                let k = sized(op, Role::Scalar, s, FIELD_BYTES)?;
                let q = backend.bn254_mul(x, k).map_err(|e| JlvmError::crypto(op, e.about(Role::Point)))?;
                values::bounded(op, Value::bytes(q))
            }
            _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(2), args.len())),
        },
        Op::Bn254Pairing => pairing(backend, op, args),
        Op::MerkleVerify => merkle(backend, op, args),
        Op::MerkleConsistencyVerify => consistency(backend, op, args),
        Op::TrieVerify => trie(backend, op, args),
        Op::TriePrefixVerify => trie_prefix(backend, op, args),
        Op::TrieRangeVerify => trie_range(backend, op, args),
        _ => Err(JlvmError::crypto(op, CryptoReason::Unavailable)),
    }
}

fn bytes(op: Op, v: &Value) -> Result<&[u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        other => Err(JlvmError::expected(op, Role::Argument, &[ValueKind::Bytes], other)),
    }
}

fn role_bytes(op: Op, role: Role, v: &Value) -> Result<&[u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        other => Err(JlvmError::expected(op, role, &[ValueKind::Bytes], other)),
    }
}

/// Bytes of exactly `width`: the wrong kind is `Type`, the wrong width `Crypto`.
fn sized(op: Op, role: Role, v: &Value, width: usize) -> Result<&[u8]> {
    let b = role_bytes(op, role, v)?;
    if b.len() == width {
        Ok(b)
    } else {
        Err(JlvmError::crypto(op, CryptoReason::ByteWidth { role, expected: width, actual: b.len() }))
    }
}

/// 32 bytes, big-endian, below the BN254 scalar field modulus `r`.
fn fr(op: Op, role: Role, v: &Value) -> Result<&[u8]> {
    let b = sized(op, role, v, FIELD_BYTES)?;
    let r = BigInt::parse_bytes(BN254_R.as_bytes(), 10).unwrap_or_default();
    let x = BigInt::from_bytes_be(Sign::Plus, b);
    if x < r {
        Ok(b)
    } else {
        let cause = CryptoCause::Poseidon { error: PoseidonError::NonCanonical { negative: false, bits: x.bits() } };
        Err(JlvmError::crypto(op, CryptoReason::Refused { cause: Box::new(cause), role }))
    }
}

/// `[key, message, signature]`, all bytes.
fn triple(op: Op, args: &[Value]) -> Result<(&[u8], &[u8], &[u8])> {
    match args {
        [k, m, s] => Ok((bytes(op, k)?, bytes(op, m)?, bytes(op, s)?)),
        _ => Err(JlvmError::arity(op, ArgumentCount::Exactly(3), args.len())),
    }
}

/// `poseidon [x1, .., xn]` or `[[x1, .., xn]]`, `1 <= n <= 4`.
fn poseidon(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let inputs: &[Value] = match args {
        [Value::Array(vs)] if !vs.items().is_empty() => vs.items(),
        _ => args,
    };
    if inputs.is_empty() || inputs.len() > MAX_POSEIDON_INPUTS {
        return Err(JlvmError::arity(op, ArgumentCount::Between(1, MAX_POSEIDON_INPUTS), inputs.len()));
    }
    let xs = inputs.iter().enumerate().map(|(i, v)| fr(op, Role::Input(i), v)).collect::<Result<Vec<_>>>()?;
    let digest = backend.poseidon(&xs).map_err(|e| JlvmError::crypto(op, e.into()))?;
    values::bounded(op, Value::bytes(digest))
}

/// `pmt_verify [root, leaf, index, [siblings, root-first], depth]`. The depth is the program's, never the proof's: it
/// is in `1..=256` (`Depth`), the path has exactly that many siblings (`DepthMismatch`), and the index is in
/// `[0, 2^depth)` (`Position`), all checked before any sibling is decoded (zk.md section 4, conformance.md's decoding
/// order).
fn pmt(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let [root_v, leaf_v, index_v, siblings_v, depth_v] = args else {
        return Err(JlvmError::arity(op, ArgumentCount::Exactly(5), args.len()));
    };
    let root = fr(op, Role::Root, root_v)?;
    let leaf = fr(op, Role::Leaf, leaf_v)?;
    let Value::Int(index) = index_v else {
        return Err(JlvmError::expected(op, Role::Index, &[ValueKind::Int], index_v));
    };
    let Value::Array(raw) = siblings_v else {
        return Err(JlvmError::expected(op, Role::Siblings, &[ValueKind::Array], siblings_v));
    };
    let Value::Int(depth_i) = depth_v else {
        return Err(JlvmError::expected(op, Role::Depth, &[ValueKind::Int], depth_v));
    };
    let refused = |error: PoseidonMerkleError, role: Role| {
        JlvmError::crypto(op, CryptoReason::Refused { cause: Box::new(CryptoCause::PoseidonMerkle { error }), role })
    };
    // decided on the borrowed integer, never rendered: a depth out of range is named by its sign and bit length
    let depth = match depth_i.to_usize() {
        Some(d) if (1..=MAX_PMT_DEPTH).contains(&d) => d,
        _ => {
            let error =
                PoseidonMerkleError::Depth { negative: depth_i.is_negative(), depth_bits: depth_i.magnitude_bits() };
            return Err(refused(error, Role::Depth));
        }
    };
    let count = raw.items().len();
    if count != depth {
        return Err(refused(
            PoseidonMerkleError::DepthMismatch {
                expected: u64::try_from(depth).unwrap_or(u64::MAX),
                actual: u64::try_from(count).unwrap_or(u64::MAX),
            },
            Role::Siblings,
        ));
    }
    // the index against the program's depth, an argument's O(1) check, before any sibling is decoded; by its cached
    // sign and bit length, never its digits
    let depth_bits = u64::try_from(depth).unwrap_or(u64::MAX);
    if index.is_negative() || index.magnitude_bits() > depth_bits {
        return Err(refused(
            PoseidonMerkleError::Position {
                negative: index.is_negative(),
                position_bits: index.magnitude_bits(),
                depth: depth_bits,
            },
            Role::Index,
        ));
    }
    let siblings =
        raw.items().iter().enumerate().map(|(i, v)| fr(op, Role::Sibling(i), v)).collect::<Result<Vec<_>>>()?;
    backend
        .pmt_verify(root, leaf, index, &siblings, depth)
        .map(Value::Bool)
        .map_err(|e| JlvmError::crypto(op, e.about(Role::Index)))
}

/// `bn254_pairing [[g1, g2], ..]` or `[[[g1, g2], ..]]`: a single argument whose elements are all arrays is the list.
fn pairing(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let pairs: &[Value] = match args {
        [Value::Array(vs)] if vs.items().iter().all(|v| matches!(v, Value::Array(_))) => vs.items(),
        _ => args,
    };
    if pairs.len() > MAX_PAIRS {
        return Err(JlvmError::crypto(op, CryptoReason::PairCount { max: MAX_PAIRS, actual: pairs.len() }));
    }
    let ps = pairs
        .iter()
        .enumerate()
        .map(|(i, v)| match v {
            Value::Array(a) => match a.items() {
                [g1, g2] => Ok((sized(op, Role::PairG1(i), g1, G1_BYTES)?, sized(op, Role::PairG2(i), g2, G2_BYTES)?)),
                other => Err(JlvmError::crypto(op, CryptoReason::PairWidth { index: i, actual: other.len() })),
            },
            other => Err(JlvmError::expected(op, Role::Pair(i), &[ValueKind::Array], other)),
        })
        .collect::<Result<Vec<_>>>()?;
    backend.bn254_pairing(&ps).map(Value::Bool).map_err(|e| JlvmError::crypto(op, e.about(Role::Pairing)))
}

// ---- Merkle trees (merkle.md)

/// A SHA-256 digest: bytes (`Type`) of 32 bytes (`Crypto`).
fn digest(op: Op, role: Role, v: &Value) -> Result<&[u8]> {
    let b = match v {
        Value::Bytes(b) => b,
        other => return Err(JlvmError::expected(op, role, &[ValueKind::Bytes], other)),
    };
    // a digest of the wrong length is the hash family's refusal, as the reference's `Digest.fromBytes` makes it
    match dilf4s_core::hash::Digest::<dilf4s_core::hash::Sha256>::from_slice(b) {
        Ok(_) => Ok(b),
        Err(error) => {
            Err(JlvmError::crypto(op, CryptoReason::Refused { cause: Box::new(CryptoCause::Hash { error }), role }))
        }
    }
}

/// A trusted tree head `{root, size}`: a map of exactly those two keys, else `TreeHead`; then its root (a digest),
/// then its size (`TreeSize`), as the reference's `head` checks them.
fn head(op: Op, which: TreeHead, v: &Value) -> Result<(&[u8], u64)> {
    let crypto = |reason: CryptoReason| JlvmError::crypto(op, reason);
    let (root, size) = match v {
        Value::Map(m) if m.len() == 2 => (m.get("root"), m.get("size")),
        _ => (None, None),
    };
    let (Some(root), Some(size)) = (root, size) else {
        return Err(crypto(CryptoReason::TreeHead(which)));
    };
    let root = digest(op, Role::HeadRoot(which), root)?;
    let size = match size {
        Value::Int(n) if !n.is_negative() => n.to_i64().and_then(|n| u64::try_from(n).ok()),
        _ => None,
    }
    .ok_or_else(|| crypto(CryptoReason::TreeSize(which)))?;
    Ok((root, size))
}

/// The optional last argument: none, or `"rfc6962"`.
fn profile(op: Op, rest: &[Value]) -> Result<MerkleProfile> {
    match rest {
        [] => Ok(MerkleProfile::Tagged),
        [Value::Text(t)] if t == "rfc6962" => Ok(MerkleProfile::Rfc6962),
        _ => Err(JlvmError::domain(op, DomainReason::MerkleProfile)),
    }
}

/// Claims (a leaf, a value, a listing's values) together at most [`MAX_PROOF_WEIGHT`], from their weights, before any
/// is hashed and before the proof is decoded: heavier is `Crypto` (docs/specs/conformance.md section 5), caused by the
/// structure's own `TooLarge` (`too_large`, given the limit), as its verifiers refuse it.
fn claims<'a>(op: Op, too_large: fn(u64) -> CryptoCause, values: impl IntoIterator<Item = &'a Value>) -> Result<()> {
    let total = values.into_iter().fold(0u64, |t, v| t.saturating_add(v.weight()));
    if total > MAX_PROOF_WEIGHT {
        return Err(JlvmError::crypto(
            op,
            CryptoReason::Refused { cause: Box::new(too_large(MAX_PROOF_WEIGHT)), role: Role::Argument },
        ));
    }
    Ok(())
}

/// A Merkle claim over the weight cap: the Merkle tree's `TooLarge`.
fn merkle_too_large(limit: u64) -> CryptoCause {
    CryptoCause::Merkle { error: MerkleError::TooLarge { limit } }
}

/// A trie claim over the weight cap: the trie's `TooLarge`.
fn trie_too_large(limit: u64) -> CryptoCause {
    CryptoCause::Trie { error: TrieError::TooLarge { limit } }
}

fn merkle(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let [h, leaf, proof, rest @ ..] = args else {
        return Err(JlvmError::arity(op, ArgumentCount::Between(3, 4), args.len()));
    };
    let fail = |e: CryptoFailure| JlvmError::crypto(op, e.into());
    let (root, size) = head(op, TreeHead::Head, h)?;
    // cheap checks first: the leaf's kind, then its weight, then the proof
    let profiled = match (profile(op, rest)?, leaf) {
        (MerkleProfile::Tagged, v) => MerkleLeaf::Tagged(v),
        (MerkleProfile::Rfc6962, Value::Bytes(b)) => MerkleLeaf::Rfc6962(b),
        (MerkleProfile::Rfc6962, other) => {
            return Err(JlvmError::expected(op, Role::Rfc6962Leaf, &[ValueKind::Bytes], other));
        }
    };
    claims(op, merkle_too_large, [leaf])?;
    let claimed = backend.merkle_inclusion_size(proof).map_err(fail)?;
    // the size comes from the trusted head: a smaller tree's root can satisfy a proof claiming a larger size
    if claimed != size {
        return Ok(Value::Bool(false));
    }
    backend.merkle_inclusion_verify(root, profiled, proof).map(Value::Bool).map_err(fail)
}

fn consistency(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let [o, n, proof, rest @ ..] = args else {
        return Err(JlvmError::arity(op, ArgumentCount::Between(3, 4), args.len()));
    };
    let fail = |e: CryptoFailure| JlvmError::crypto(op, e.into());
    let (old_root, old_size) = head(op, TreeHead::OldHead, o)?;
    let (new_root, new_size) = head(op, TreeHead::NewHead, n)?;
    let p = profile(op, rest)?;
    let (claimed_old, claimed_new) = backend.merkle_consistency_sizes(proof).map_err(fail)?;
    if claimed_old != old_size || claimed_new != new_size {
        return Ok(Value::Bool(false));
    }
    backend.merkle_consistency_verify(p, old_root, new_root, proof).map(Value::Bool).map_err(fail)
}

// ---- binary Patricia tries (trie.md)

/// `{"fixed": n}` or `{"variable": max}`: anything else, or a bound out of range, is `Domain`; not a map is `Type`.
fn mode(op: Op, v: &Value) -> Result<KeyMode> {
    let domain = |reason: DomainReason| JlvmError::domain(op, reason);
    let Value::Map(m) = v else {
        return Err(JlvmError::expected(op, Role::Mode, &[ValueKind::Map], v));
    };
    let mut entries = m.entries();
    match (entries.next(), entries.next()) {
        (Some((k, Value::Int(n))), None) if n.to_i32().is_some() => {
            let n = n.to_i64().unwrap_or(-1);
            match k.as_str() {
                "fixed" => KeyMode::fixed_width(n).map_err(|r| domain(DomainReason::TrieMode(r))),
                "variable" => KeyMode::variable_width(n).map_err(|r| domain(DomainReason::TrieMode(r))),
                _ => Err(domain(DomainReason::TrieModeShape)),
            }
        }
        _ => Err(domain(DomainReason::TrieModeShape)),
    }
}

/// A key: bytes (`Type`) valid for the mode (`Crypto`).
fn key_path(op: Op, m: KeyMode, v: &Value) -> Result<&[u8]> {
    let b = match v {
        Value::Bytes(b) => b,
        other => return Err(JlvmError::expected(op, Role::Key, &[ValueKind::Bytes], other)),
    };
    // the trie's own refusal of the key, about the argument, as the reference refuses every trie failure
    m.check(b).map(|()| &b[..]).map_err(|reason| {
        let cause = Box::new(CryptoCause::Trie { error: TrieError::InvalidKey { reason } });
        JlvmError::crypto(op, CryptoReason::Refused { cause, role: Role::Argument })
    })
}

/// Claimed entries: `[key, value]` pairs with a value, keys valid for the mode.
fn entries(op: Op, m: KeyMode, v: &Value) -> Result<Vec<TrieEntry<'_>>> {
    let Value::Array(es) = v else {
        return Err(JlvmError::expected(op, Role::Entries, &[ValueKind::Array], v));
    };
    es.items()
        .iter()
        .map(|e| match e {
            Value::Array(a) => match a.items() {
                [k, x] if *x != Value::Null => key_path(op, m, k).map(|k| (k, x)),
                _ => Err(JlvmError::type_error(op, TypeReason::Entry)),
            },
            _ => Err(JlvmError::type_error(op, TypeReason::Entry)),
        })
        .collect()
}

fn trie(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let [md, root, key, value, proof] = args else {
        return Err(JlvmError::arity(op, ArgumentCount::Exactly(5), args.len()));
    };
    // cheap checks first: each argument in order (the mode, the root, the key, the claim), then the proof
    let m = mode(op, md)?;
    let r = digest(op, Role::Root, root)?;
    let k = key_path(op, m, key)?;
    let claimed = (*value != Value::Null).then_some(value);
    claims(op, trie_too_large, claimed)?;
    backend.trie_verify(m, r, k, claimed, proof).map(Value::Bool).map_err(|e| JlvmError::crypto(op, e.into()))
}

fn trie_prefix(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let [md, root, prefix, es, proof] = args else {
        return Err(JlvmError::arity(op, ArgumentCount::Exactly(5), args.len()));
    };
    // cheap checks first: each argument in order (the mode, the root, the prefix, the entries), then the proof
    let m = mode(op, md)?;
    let r = digest(op, Role::Root, root)?;
    let pre = match prefix {
        Value::Bytes(b) => &b[..],
        other => return Err(JlvmError::expected(op, Role::Prefix, &[ValueKind::Bytes], other)),
    };
    let claimed = entries(op, m, es)?;
    claims(op, trie_too_large, claimed.iter().map(|(_, v)| *v))?;
    backend.trie_prefix_verify(m, r, pre, &claimed, proof).map(Value::Bool).map_err(|e| JlvmError::crypto(op, e.into()))
}

fn trie_range(backend: &dyn CryptoBackend, op: Op, args: &[Value]) -> Result<Value> {
    let [md, root, from, until, es, proof] = args else {
        return Err(JlvmError::arity(op, ArgumentCount::Exactly(6), args.len()));
    };
    // cheap checks first: each argument in order (the mode, the root, the bounds, the entries), then the proof
    let m = mode(op, md)?;
    let r = digest(op, Role::Root, root)?;
    let lo = match from {
        Value::Bytes(b) => &b[..],
        other => return Err(JlvmError::expected(op, Role::From, &[ValueKind::Bytes], other)),
    };
    let hi = match until {
        Value::Null => None,
        Value::Bytes(b) => Some(&b[..]),
        other => return Err(JlvmError::expected(op, Role::Until, &[ValueKind::Bytes, ValueKind::Null], other)),
    };
    let claimed = entries(op, m, es)?;
    claims(op, trie_too_large, claimed.iter().map(|(_, v)| *v))?;
    backend
        .trie_range_verify(m, r, lo, hi, &claimed, proof)
        .map(Value::Bool)
        .map_err(|e| JlvmError::crypto(op, e.into()))
}
