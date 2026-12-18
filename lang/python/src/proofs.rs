//! `dilf4s.proofs` (dilf4s-proofs): Merkle trees (dilf4s's tagged profile and RFC 6962), binary tries, Poseidon and its
//! Merkle tree, BN254, Groth16 and SP1's Groth16 verifier. Versioned tries are in [`crate::versioned`].
//!
//! The Rust verifiers are generic over the hash; here the hash is chosen at run time, by name, and each call is
//! dispatched to the Rust code for that hash ([`with_hasher!`]). A digest argument of the wrong length is refused by the
//! family's malformed-input kind (`Encoding`), as the JLVM's operations refuse one.

// The Merkle helpers return the generated `MerkleError` by value, as `dilf4s_proofs::merkle`'s verifiers do: a
// decoder's typed refusal makes it 128 bytes, built only when an input is refused.
#![allow(
    clippy::result_large_err,
    reason = "the generated MerkleError is returned by value, as the verifiers return it"
)]

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use dilf4s_core::codec::Model as _;
use dilf4s_core::commitment::committable;
use dilf4s_core::error::{EncodeError, HostType};
use dilf4s_core::hash::{Digest, HashAlgorithm, HashError, Hasher};
use dilf4s_core::{BigInt, Value};
use dilf4s_proofs::Bits;
use dilf4s_proofs::merkle::{
    self, ConsistencyProof, InclusionProof, MerkleDigestSubject, MerkleEncodingReason, MerkleError, MerkleHashing as _,
    MerkleHead, MerkleTree, Rfc6962, Tagged, TreeHead,
};
use dilf4s_proofs::poseidon::merkle::{
    PoseidonElementSubject, PoseidonEncodingReason, PoseidonMerkleError, PoseidonMerkleProof,
};
use dilf4s_proofs::poseidon::{self, Fr, PoseidonError};
use dilf4s_proofs::trie::{
    self, KeyMode, Lookup, Trie, TrieDigestSubject, TrieEncodingReason, TrieError, TrieHashing, TrieProof,
    VerifiedProof,
};
use dilf4s_proofs::zk::groth16::{self, Groth16Error, Groth16KeyPoint, Groth16MalformedReason, Groth16Subject};
use dilf4s_proofs::zk::{self, ZkError};
use pyo3::prelude::*;
use pyo3::pyclass::CompareOp;

use crate::boundary::{
    Answer, At, Fail, Held, Module, Reads, at, bigint, bytes, bytes_len, call, count, each_item, i64_saturating_arg,
    instance, is_int, items_within, py_bool, py_bytes, py_int, py_none, py_tuple, py_u64, tuple_of, u64_arg, value,
};
use crate::core_api::as_algorithm;
use crate::errors::Refusal;
use crate::value::py_value;

/// Runs `$body` with `$H` the Rust hasher of `$alg`.
macro_rules! with_hasher {
    ($alg:expr, $H:ident => $body:expr) => {
        match $alg {
            HashAlgorithm::Sha256 => {
                type $H = dilf4s_core::hash::Sha256;
                $body
            }
            HashAlgorithm::Sha512 => {
                type $H = dilf4s_core::hash::Sha512;
                $body
            }
            HashAlgorithm::Sha3_256 => {
                type $H = dilf4s_core::hash::Sha3_256;
                $body
            }
            HashAlgorithm::Sha3_512 => {
                type $H = dilf4s_core::hash::Sha3_512;
                $body
            }
            HashAlgorithm::Keccak256 => {
                type $H = dilf4s_core::hash::Keccak256;
                $body
            }
            HashAlgorithm::Blake2b256 => {
                type $H = dilf4s_core::hash::Blake2b256;
                $body
            }
            HashAlgorithm::Blake2b512 => {
                type $H = dilf4s_core::hash::Blake2b512;
                $body
            }
        }
    };
}

pub(crate) use with_hasher;

/// A run-time algorithm, `SHA-256` when none is given.
fn algorithm_or_sha256<'py>(obj: Option<&Bound<'py, PyAny>>, place: At) -> Result<HashAlgorithm, Fail<'py>> {
    obj.filter(|o| !o.is_none()).map_or(Ok(HashAlgorithm::Sha256), |a| as_algorithm(a, place))
}

/// A digest of `H` from bytes, or the hash family's refusal of its width, which the caller's family names the digest by.
pub(crate) fn digest_of<H: Hasher, E>(b: &[u8], refuse: impl FnOnce(HashError) -> E) -> Result<Digest<H>, E> {
    Digest::<H>::from_slice(b).map_err(refuse)
}

/// An index as a refusal names it.
fn index64(i: usize) -> u64 {
    u64::try_from(i).unwrap_or(u64::MAX)
}

/// A digest argument of a hashing function (a node's children, a leaf's or branch's value hash), which no proof
/// family names: one of the wrong width is the hash family's own refusal of it.
fn hashed<H: Hasher>(b: &[u8]) -> Result<Digest<H>, HashError> {
    Digest::<H>::from_slice(b)
}

/// A list or tuple of Merkle digests of `H` (the argument at `place`; `subject` names each by its index), measured and
/// none copied: every element's type first, each checked as it is taken and none taken past the first refused, so a
/// boundary `TypeMismatch` keeps precedence; then the first of another width, refused by its measured length as
/// [`merkle::digest_of`] refuses it. [`copied`] then copies them.
fn merkle_digests_measured<'py, H: Hasher>(
    obj: &Bound<'py, PyAny>,
    place: At,
    subject: fn(u64) -> MerkleDigestSubject,
) -> Result<Vec<Bound<'py, PyAny>>, Fail<'py>> {
    let all = each_item(obj, place)?
        .enumerate()
        .map(|(i, b)| bytes_len(&b, place.element(i)).map(|n| (b, n)))
        .collect::<Result<Vec<_>, _>>()?;
    all.iter()
        .enumerate()
        .try_for_each(|(i, (_, n))| merkle_digest_fits::<H>(*n, subject(index64(i))))
        .map_err(merkle_err(obj.py()))?;
    Ok(all.into_iter().map(|(b, _)| b).collect())
}

/// The byte strings `bs` (the argument at `place`, each already checked to be bytes), copied.
fn copied<'py>(bs: &[Bound<'py, PyAny>], place: At) -> Result<Vec<Vec<u8>>, Fail<'py>> {
    bs.iter().enumerate().map(|(i, b)| bytes(b, place.element(i)).map(Cow::into_owned)).collect()
}

/// [`merkle_digests_measured`], then each copied.
fn merkle_digest_list<'py, H: Hasher>(
    obj: &Bound<'py, PyAny>,
    place: At,
    subject: fn(u64) -> MerkleDigestSubject,
) -> Result<Vec<Vec<u8>>, Fail<'py>> {
    copied(&merkle_digests_measured::<H>(obj, place, subject)?, place)
}

/// A caller's Merkle digest (`subject`), measured (`actual` bytes) before it is copied: one of another width is the
/// `Encoding` refusal the digest itself would get ([`merkle::digest_of`]).
fn merkle_digest_fits<H: Hasher>(actual: usize, subject: MerkleDigestSubject) -> Result<(), MerkleError> {
    if actual == H::OUTPUT_SIZE {
        return Ok(());
    }
    let error = HashError::InvalidLength {
        algorithm: H::ALGORITHM,
        expected: index64(H::OUTPUT_SIZE),
        actual: index64(actual),
    };
    Err(MerkleEncodingReason::InvalidDigest { subject, error }.into())
}

// ------------------------------------------------------------------------------------------------ Merkle

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Tagged,
    Rfc6962,
}

/// A Merkle profile over a hash: dilf4s's tagged profile, whose leaves are values committed by `commit(v)`, or RFC
/// 6962's, whose leaves are bytes.
#[pyclass(frozen, module = "dilf4s._native", name = "MerkleHashing")]
pub(crate) struct PyMerkleHashing {
    profile: Profile,
    alg: HashAlgorithm,
}

/// A caller's Merkle digest argument: a wrong width is refused naming it, before the proof is read.
fn merkle_argument<H: Hasher>(b: &[u8], subject: MerkleDigestSubject) -> Result<Digest<H>, MerkleError> {
    merkle::digest_of::<H>(b, subject)
}

/// A list of Merkle digests (a proof's path, or the leaf hashes of a root), the first of the wrong width refused by
/// its index, as `subject` names it.
fn merkle_digests<H: Hasher>(
    digests: &[Vec<u8>],
    subject: fn(u64) -> MerkleDigestSubject,
) -> Result<Vec<Digest<H>>, MerkleError> {
    digests.iter().enumerate().map(|(i, b)| merkle::digest_of::<H>(b, subject(index64(i)))).collect()
}

/// A proof path's element, by its index.
const fn path_element(index: u64) -> MerkleDigestSubject {
    MerkleDigestSubject::Path { index }
}

/// A caller's leaf hash, by its index in the list of leaves.
const fn leaf_hash_at(index: u64) -> MerkleDigestSubject {
    MerkleDigestSubject::LeafHashes { index }
}

fn hashing_of<'a, 'py>(obj: &'a Bound<'py, PyAny>, place: At) -> Result<&'a PyMerkleHashing, Fail<'py>> {
    obj.cast::<PyMerkleHashing>().map(Bound::get).map_err(|_| place.refused(HostType::MerkleHashing))
}

/// The Merkle family's refusal.
fn merkle_err<'py>(py: Python<'py>) -> impl Fn(MerkleError) -> Fail<'py> {
    move |e| e.refuse(py)
}

/// The hash family's refusal.
fn hash_err<'py>(py: Python<'py>) -> impl Fn(HashError) -> Fail<'py> {
    move |e| e.refuse(py)
}

#[pymethods]
impl PyMerkleHashing {
    /// The dilf4s profile: tagged leaf, node and empty hashes; a leaf is a value committed by `commit(v)`.
    #[staticmethod]
    #[pyo3(signature = (algorithm = None))]
    fn tagged(py: Python<'_>, algorithm: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        call(py, || {
            Ok(Bound::new(py, Self { profile: Profile::Tagged, alg: algorithm_or_sha256(algorithm, at(0))? })?
                .into_any())
        })
    }

    /// The RFC 6962 profile: `H(0x00 || d)`, `H(0x01 || l || r)` and `H("")`, over leaf bytes.
    #[staticmethod]
    #[pyo3(signature = (algorithm = None))]
    fn rfc6962(py: Python<'_>, algorithm: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        call(py, || {
            Ok(Bound::new(py, Self { profile: Profile::Rfc6962, alg: algorithm_or_sha256(algorithm, at(0))? })?
                .into_any())
        })
    }

    /// `tagged` or `rfc6962`.
    #[getter]
    fn profile(&self) -> &'static str {
        match self.profile {
            Profile::Tagged => "tagged",
            Profile::Rfc6962 => "rfc6962",
        }
    }

    /// The hash algorithm.
    #[getter]
    fn algorithm(&self) -> &'static str {
        self.alg.name()
    }

    /// The digest size in bytes.
    #[getter]
    fn size(&self) -> usize {
        self.alg.output_size()
    }

    /// The root of the empty tree.
    #[getter]
    fn empty<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        let e = with_hasher!(self.alg, H => match self.profile {
            Profile::Tagged => Tagged::<H>::new().empty_hash().as_bytes().to_vec(),
            Profile::Rfc6962 => Rfc6962::<H>::new().empty_hash().as_bytes().to_vec(),
        });
        py_bytes(py, &e)
    }

    /// A leaf's hash: a `Value` for the tagged profile, bytes for RFC 6962.
    fn leaf_hash(&self, leaf: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = leaf.py();
        call(py, || {
            let h = match self.profile {
                Profile::Tagged => {
                    let v = value(leaf, at(0))?;
                    let alg = self.alg;
                    // the commitment settled before a profile is built, which hashes its tags
                    let h = py.detach(|| {
                        committable(&v)?;
                        with_hasher!(alg, H => Tagged::<H>::new().leaf_hash(&v).map(|d| d.as_bytes().to_vec()))
                    });
                    h.map_err(|e| EncodeError::from(e).refuse(py))?
                }
                Profile::Rfc6962 => {
                    let b = bytes(leaf, at(0))?;
                    let h =
                        with_hasher!(self.alg, H => Rfc6962::<H>::new().leaf_hash(&b).map(|d| d.as_bytes().to_vec()));
                    h.map_err(|e| EncodeError::from(e).refuse(py))?
                }
            };
            Ok(py_bytes(py, &h))
        })
    }

    /// An interior node's hash.
    fn node_hash(&self, left: &Bound<'_, PyAny>, right: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = left.py();
        call(py, || {
            let (l, r) = (bytes(left, at(0))?, bytes(right, at(1))?);
            let h = with_hasher!(self.alg, H => {
                let (l, r) = (hashed::<H>(&l).map_err(hash_err(py))?, hashed::<H>(&r).map_err(hash_err(py))?);
                match self.profile {
                    Profile::Tagged => Tagged::<H>::new().node_hash(&l, &r).as_bytes().to_vec(),
                    Profile::Rfc6962 => Rfc6962::<H>::new().node_hash(&l, &r).as_bytes().to_vec(),
                }
            });
            Ok(py_bytes(py, &h))
        })
    }

    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> Py<PyAny> {
        let py = other.py();
        let same = |o: &Self| self.profile == o.profile && self.alg == o.alg;
        match (other.cast::<Self>(), op) {
            (Ok(o), CompareOp::Eq) => py_bool(py, same(o.get())).unbind(),
            (Ok(o), CompareOp::Ne) => py_bool(py, !same(o.get())).unbind(),
            _ => py.NotImplemented(),
        }
    }

    fn __hash__(&self) -> u64 {
        u64::from(self.profile == Profile::Tagged)
            .wrapping_mul(31)
            .wrapping_add(u64::try_from(self.alg.output_size()).unwrap_or(0))
    }

    fn __repr__(&self) -> String {
        alloc::format!("MerkleHashing({}, {})", self.profile(), self.alg.name())
    }
}

/// The root over leaf hashes (a list or tuple of digests): adjacent nodes paired level by level, an unpaired last node
/// promoted.
#[pyfunction]
fn merkle_root(hashing: &Bound<'_, PyAny>, leaf_hashes: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let m = hashing_of(hashing, at(0))?;
        let leaves = with_hasher!(m.alg, H => merkle_digest_list::<H>(leaf_hashes, at(1), leaf_hash_at))?;
        let root = with_hasher!(m.alg, H => {
            let ds = merkle_digests::<H>(&leaves, leaf_hash_at).map_err(merkle_err(py))?;
            py.detach(|| match m.profile {
                Profile::Tagged => merkle::root(&Tagged::<H>::new(), &ds).as_bytes().to_vec(),
                Profile::Rfc6962 => merkle::root(&Rfc6962::<H>::new(), &ds).as_bytes().to_vec(),
            })
        });
        Ok(py_bytes(py, &root))
    })
}

/// The leaf hashes of a tree to prove (the argument at 1), each `bytes` and of the hashing's width, read only once the
/// caller's index or old size has passed against their count; then the tree built and `prove` run on it with the GIL
/// released.
fn produced<'py, P>(
    py: Python<'py>,
    m: &PyMerkleHashing,
    leaf_hashes: &Bound<'py, PyAny>,
    prove: impl Fn(&dyn Prover) -> Result<P, MerkleError> + Send + Sync,
) -> Result<P, Fail<'py>>
where
    P: Send,
{
    let leaves = with_hasher!(m.alg, H => merkle_digest_list::<H>(leaf_hashes, at(1), leaf_hash_at))?;
    let profile = m.profile;
    with_hasher!(m.alg, H => {
        let ds = merkle_digests::<H>(&leaves, leaf_hash_at).map_err(merkle_err(py))?;
        py.detach(|| match profile {
            Profile::Tagged => prove(&MerkleTree::new(&Tagged::<H>::new(), ds)),
            Profile::Rfc6962 => prove(&MerkleTree::new(&Rfc6962::<H>::new(), ds)),
        })
        .map_err(merkle_err(py))
    })
}

/// A tree's proofs as the bindings hold them: the path's digests as bytes (the boundary erases the hash).
trait Prover {
    /// The inclusion proof of the leaf at `index`: `(index, size, path)`.
    fn inclusion(&self, index: u64) -> Result<(u64, u64, Vec<Vec<u8>>), MerkleError>;
    /// The consistency proof from the first `old_size` leaves: `(old_size, new_size, path)`.
    fn consistency(&self, old_size: u64) -> Result<(u64, u64, Vec<Vec<u8>>), MerkleError>;
}

fn path_bytes<H: Hasher>(path: &[Digest<H>]) -> Vec<Vec<u8>> {
    path.iter().map(|d| d.as_bytes().to_vec()).collect()
}

impl<H: Hasher> Prover for MerkleTree<H> {
    fn inclusion(&self, index: u64) -> Result<(u64, u64, Vec<Vec<u8>>), MerkleError> {
        self.inclusion_proof(index).map(|p| (p.index(), p.size(), path_bytes(p.path())))
    }

    fn consistency(&self, old_size: u64) -> Result<(u64, u64, Vec<Vec<u8>>), MerkleError> {
        self.consistency_proof(old_size).map(|p| (p.old_size(), p.new_size(), path_bytes(p.path())))
    }
}

/// The inclusion proof (RFC 9162 section 2.1.3.1) of the leaf at `index` in the tree over `leaf_hashes` (a list or
/// tuple of digests). Cheap checks first: every argument's type (the leaf hashes counted, none read; the index a
/// `u64`, else a `TypeMismatch`, `uint64`), then the index against the count (`IndexOutOfRange`, naming the caller's
/// index exactly, for one not below it), and only then every leaf hash's type, then the first of another width
/// (`Encoding` naming it), measured, before any is copied or anything hashed.
#[pyfunction]
fn merkle_inclusion_proof(
    hashing: &Bound<'_, PyAny>,
    leaf_hashes: &Bound<'_, PyAny>,
    index: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let m = hashing_of(hashing, at(0))?;
        let size = index64(count(leaf_hashes, at(1))?);
        let index = u64_arg(index, at(2))?;
        if index >= size {
            return Err(MerkleError::IndexOutOfRange { index: i128::from(index), size: i128::from(size) }.refuse(py));
        }
        let (index, size, path) = produced(py, m, leaf_hashes, |t| t.inclusion(index))?;
        Ok(Bound::new(py, PyInclusionProof { alg: m.alg, index, size, path })?.into_any())
    })
}

/// The consistency proof (RFC 9162 section 2.1.4.1) from the tree's first `old_size` leaves to all of `leaf_hashes`:
/// empty for 0 or the whole tree. Checked as `merkle_inclusion_proof` is, the old size (a `u64`) against the count
/// (`InvalidSizes`, naming the caller's old size exactly, for one past it) before any leaf hash is read.
#[pyfunction]
fn merkle_consistency_proof(
    hashing: &Bound<'_, PyAny>,
    leaf_hashes: &Bound<'_, PyAny>,
    old_size: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let m = hashing_of(hashing, at(0))?;
        let size = index64(count(leaf_hashes, at(1))?);
        let old_size = u64_arg(old_size, at(2))?;
        if old_size > size {
            let (old_size, new_size) = (i128::from(old_size), i128::from(size));
            return Err(MerkleError::InvalidSizes { old_size, new_size }.refuse(py));
        }
        let (old_size, new_size, path) = produced(py, m, leaf_hashes, |t| t.consistency(old_size))?;
        Ok(Bound::new(py, PyConsistencyProof { alg: m.alg, old_size, new_size, path })?.into_any())
    })
}

/// An inclusion proof (RFC 9162 section 2.1.3): a leaf's index, the tree's size and the audit path.
#[pyclass(frozen, module = "dilf4s._native", name = "InclusionProof")]
pub(crate) struct PyInclusionProof {
    alg: HashAlgorithm,
    index: u64,
    size: u64,
    path: Vec<Vec<u8>>,
}

/// A consistency proof (RFC 9162 section 2.1.4): an old size, a new size and the path.
#[pyclass(frozen, module = "dilf4s._native", name = "ConsistencyProof")]
pub(crate) struct PyConsistencyProof {
    alg: HashAlgorithm,
    old_size: u64,
    new_size: u64,
    path: Vec<Vec<u8>>,
}

fn path_tuple<'py>(py: Python<'py>, path: &[Vec<u8>]) -> PyResult<Bound<'py, PyAny>> {
    py_tuple(py, path.iter().map(|p| py_bytes(py, p)).collect())
}

impl PyInclusionProof {
    fn typed<H: Hasher>(&self) -> Result<InclusionProof<H>, MerkleError> {
        InclusionProof::new(self.index, self.size, merkle_digests::<H>(&self.path, path_element)?)
    }
}

impl PyConsistencyProof {
    fn typed<H: Hasher>(&self) -> Result<ConsistencyProof<H>, MerkleError> {
        ConsistencyProof::new(self.old_size, self.new_size, merkle_digests::<H>(&self.path, path_element)?)
    }
}

#[pymethods]
impl PyInclusionProof {
    /// A proof from its canonical form, its digests of the hashing's algorithm.
    #[staticmethod]
    fn decode(hashing: &Bound<'_, PyAny>, form: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = hashing.py();
        call(py, || {
            let alg = hashing_of(hashing, at(0))?.alg;
            let v = value(form, at(1))?;
            let (index, size, path) = with_hasher!(alg, H => {
                let p = InclusionProof::<H>::from_value(&v).map_err(merkle_err(py))?;
                (p.index(), p.size(), p.path().iter().map(|d| d.as_bytes().to_vec()).collect())
            });
            Ok(Bound::new(py, Self { alg, index, size, path })?.into_any())
        })
    }

    /// A proof of its parts: `index < size`, both below 2**63, the path of the hashing's digests.
    #[staticmethod]
    fn of(
        hashing: &Bound<'_, PyAny>,
        index: &Bound<'_, PyAny>,
        size: &Bound<'_, PyAny>,
        path: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = hashing.py();
        call(py, || {
            let alg = hashing_of(hashing, at(0))?.alg;
            let (i, s) = (u64_arg(index, at(1))?, u64_arg(size, at(2))?);
            // the path's widths, then the index against the size, before the path is copied
            let measured = with_hasher!(alg, H => {
                let m = merkle_digests_measured::<H>(path, at(3), path_element)?;
                InclusionProof::<H>::new(i, s, Vec::new()).map_err(merkle_err(py))?;
                m
            });
            let proof = Self { alg, index: i, size: s, path: copied(&measured, at(3))? };
            with_hasher!(alg, H => proof.typed::<H>().map(drop).map_err(merkle_err(py))?);
            Ok(Bound::new(py, proof)?.into_any())
        })
    }

    /// The leaf's index.
    #[getter]
    const fn index(&self) -> u64 {
        self.index
    }

    /// The tree's size.
    #[getter]
    const fn size(&self) -> u64 {
        self.size
    }

    /// The audit path.
    #[getter]
    fn path<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        path_tuple(py, &self.path)
    }

    /// The canonical form.
    fn encode(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || {
            let v = with_hasher!(self.alg, H => self.typed::<H>().and_then(|p| p.to_value()).map_err(merkle_err(py))?);
            Ok(py_value(py, v)?)
        })
    }
}

#[pymethods]
impl PyConsistencyProof {
    /// A proof from its canonical form, its digests of the hashing's algorithm.
    #[staticmethod]
    fn decode(hashing: &Bound<'_, PyAny>, form: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = hashing.py();
        call(py, || {
            let alg = hashing_of(hashing, at(0))?.alg;
            let v = value(form, at(1))?;
            let (old_size, new_size, path) = with_hasher!(alg, H => {
                let p = ConsistencyProof::<H>::from_value(&v).map_err(merkle_err(py))?;
                (p.old_size(), p.new_size(), p.path().iter().map(|d| d.as_bytes().to_vec()).collect())
            });
            Ok(Bound::new(py, Self { alg, old_size, new_size, path })?.into_any())
        })
    }

    /// A proof of its parts: `old_size <= new_size`, both below 2**63.
    #[staticmethod]
    fn of(
        hashing: &Bound<'_, PyAny>,
        old_size: &Bound<'_, PyAny>,
        new_size: &Bound<'_, PyAny>,
        path: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = hashing.py();
        call(py, || {
            let alg = hashing_of(hashing, at(0))?.alg;
            let (o, n) = (u64_arg(old_size, at(1))?, u64_arg(new_size, at(2))?);
            // the path's widths, then the sizes, before the path is copied
            let measured = with_hasher!(alg, H => {
                let m = merkle_digests_measured::<H>(path, at(3), path_element)?;
                ConsistencyProof::<H>::new(o, n, Vec::new()).map_err(merkle_err(py))?;
                m
            });
            let proof = Self { alg, old_size: o, new_size: n, path: copied(&measured, at(3))? };
            with_hasher!(alg, H => proof.typed::<H>().map(drop).map_err(merkle_err(py))?);
            Ok(Bound::new(py, proof)?.into_any())
        })
    }

    /// The old tree's size.
    #[getter]
    const fn old_size(&self) -> u64 {
        self.old_size
    }

    /// The new tree's size.
    #[getter]
    const fn new_size(&self) -> u64 {
        self.new_size
    }

    /// The path.
    #[getter]
    fn path<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        path_tuple(py, &self.path)
    }

    /// The canonical form.
    fn encode(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || {
            let v = with_hasher!(self.alg, H => self.typed::<H>().and_then(|p| p.to_value()).map_err(merkle_err(py))?);
            Ok(py_value(py, v)?)
        })
    }
}

/// An inclusion proof of the hashing's algorithm: anything else, a proof of another algorithm included, is a
/// `TypeMismatch`.
fn inclusion_of<'a, 'py>(
    obj: &'a Bound<'py, PyAny>,
    alg: HashAlgorithm,
    place: At,
) -> Result<&'a PyInclusionProof, Fail<'py>> {
    let p = obj.cast::<PyInclusionProof>().map(Bound::get).map_err(|_| place.refused(HostType::InclusionProof))?;
    if p.alg == alg { Ok(p) } else { Err(place.refused(HostType::ProofOfAlgorithm)) }
}

/// A consistency proof of the hashing's algorithm, refused as [`inclusion_of`] refuses.
fn consistency_of<'a, 'py>(
    obj: &'a Bound<'py, PyAny>,
    alg: HashAlgorithm,
    place: At,
) -> Result<&'a PyConsistencyProof, Fail<'py>> {
    let p = obj.cast::<PyConsistencyProof>().map(Bound::get).map_err(|_| place.refused(HostType::ConsistencyProof))?;
    if p.alg == alg { Ok(p) } else { Err(place.refused(HostType::ProofOfAlgorithm)) }
}

/// RFC 9162 inclusion with the reason it fails: `None` when the leaf hash is at the proof's index under `root`.
#[pyfunction]
fn merkle_check_inclusion(
    hashing: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    leaf_hash: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    inclusion(hashing, root, leaf_hash, proof, false)
}

/// RFC 9162 inclusion as a verdict: `False` for an invalid proof or another root, a `MerkleError` for malformed input.
#[pyfunction]
fn merkle_verify_inclusion(
    hashing: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    leaf_hash: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    inclusion(hashing, root, leaf_hash, proof, true)
}

fn inclusion(
    hashing: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    leaf_hash: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
    verdict: bool,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let m = hashing_of(hashing, at(0))?;
        let (r, l) = (bytes(root, at(1))?, bytes(leaf_hash, at(2))?);
        let p = inclusion_of(proof, m.alg, at(3))?;
        let e = merkle_err(py);
        with_hasher!(m.alg, H => {
            let (r, l, p) = (merkle_argument::<H>(&r, MerkleDigestSubject::Root).map_err(&e)?, merkle_argument::<H>(&l, MerkleDigestSubject::LeafHash).map_err(&e)?, p.typed::<H>().map_err(&e)?);
            let out = match (m.profile, verdict) {
                (Profile::Tagged, false) => merkle::check_inclusion(&Tagged::<H>::new(), &r, &l, &p).map(|()| None),
                (Profile::Rfc6962, false) => merkle::check_inclusion(&Rfc6962::<H>::new(), &r, &l, &p).map(|()| None),
                (Profile::Tagged, true) => merkle::verify_inclusion(&Tagged::<H>::new(), &r, &l, &p).map(Some),
                (Profile::Rfc6962, true) => merkle::verify_inclusion(&Rfc6962::<H>::new(), &r, &l, &p).map(Some),
            };
            Ok(out.map_err(e)?.map_or_else(|| py_none(py), |v| py_bool(py, v)))
        })
    })
}

/// RFC 9162 consistency with the reason it fails: `None` when the new tree extends the old.
#[pyfunction]
fn merkle_check_consistency(
    hashing: &Bound<'_, PyAny>,
    old_root: &Bound<'_, PyAny>,
    new_root: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    consistency(hashing, old_root, new_root, proof, false)
}

/// RFC 9162 consistency as a verdict.
#[pyfunction]
fn merkle_verify_consistency(
    hashing: &Bound<'_, PyAny>,
    old_root: &Bound<'_, PyAny>,
    new_root: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    consistency(hashing, old_root, new_root, proof, true)
}

fn consistency(
    hashing: &Bound<'_, PyAny>,
    old_root: &Bound<'_, PyAny>,
    new_root: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
    verdict: bool,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let m = hashing_of(hashing, at(0))?;
        let (o, n) = (bytes(old_root, at(1))?, bytes(new_root, at(2))?);
        let p = consistency_of(proof, m.alg, at(3))?;
        let e = merkle_err(py);
        with_hasher!(m.alg, H => {
            let (o, n, p) = (merkle_argument::<H>(&o, MerkleDigestSubject::OldRoot).map_err(&e)?, merkle_argument::<H>(&n, MerkleDigestSubject::NewRoot).map_err(&e)?, p.typed::<H>().map_err(&e)?);
            let out = match (m.profile, verdict) {
                (Profile::Tagged, false) => merkle::check_consistency(&Tagged::<H>::new(), &o, &n, &p).map(|()| None),
                (Profile::Rfc6962, false) => merkle::check_consistency(&Rfc6962::<H>::new(), &o, &n, &p).map(|()| None),
                (Profile::Tagged, true) => merkle::verify_consistency(&Tagged::<H>::new(), &o, &n, &p).map(Some),
                (Profile::Rfc6962, true) => merkle::verify_consistency(&Rfc6962::<H>::new(), &o, &n, &p).map(Some),
            };
            Ok(out.map_err(e)?.map_or_else(|| py_none(py), |v| py_bool(py, v)))
        })
    })
}

/// An `int` argument as a `u64`, or `Err((negative, bits))`, its sign and its magnitude's bit length, when it is
/// negative or past 2**64 - 1: read with `int`'s own methods, never a subclass's, and never converted whole, so the
/// caller's family refuses it by its extent. What is not an `int` is a `TypeMismatch` (`integer`, at `place`).
pub(crate) fn u64_or_extent<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<Result<u64, (bool, u64)>, Fail<'py>> {
    if !is_int(obj) {
        return Err(place.refused(HostType::Integer));
    }
    if let Ok(n) = obj.extract::<u64>() {
        return Ok(Ok(n));
    }
    let int_type = obj.py().get_type::<pyo3::types::PyInt>();
    let bits: u64 = int_type.getattr("bit_length")?.call1((obj,))?.extract()?;
    Ok(Err((negative(obj)?, bits)))
}

/// A trusted head's root and size: the root a digest of the profile's (`Encoding` otherwise, naming the head's root,
/// checked first, as the caller of the JLVM's `merkle_verify` parses its head), then the size in the tree-index range,
/// 0 to 2**63 - 1 (`HeadSize` otherwise, by its sign and its magnitude's bit length).
fn head<H: Hasher>(root: &[u8], size: Result<u64, (bool, u64)>, head: MerkleHead) -> Result<TreeHead<H>, MerkleError> {
    let root = merkle_argument::<H>(root, merkle::head_root(head))?;
    // the head's size right after its root, before the next argument (cheap checks first, conformance.md)
    let size = match size {
        Ok(n) => merkle::tree_size(head, &BigInt::from(n))?,
        Err((negative, bits)) => return Err(MerkleEncodingReason::HeadSize { head, negative, bits }.into()),
    };
    Ok(TreeHead { root, size })
}

/// The JLVM's `merkle_verify`: the leaf (a `Value` for the tagged profile, bytes for RFC 6962) is at the proof's index
/// (the proof in its canonical form) of the tree `root` and `size` name. A proof of another size is `False`; a leaf
/// heavier than `MAX_PROOF_WEIGHT` is `TooLarge`, before the proof is decoded.
#[pyfunction]
fn merkle_verify(
    hashing: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    size: &Bound<'_, PyAny>,
    leaf: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let m = hashing_of(hashing, at(0))?;
        let (r, s) = (bytes(root, at(1))?, u64_or_extent(size, at(2))?);
        let e = merkle_err(py);
        let verdict = match m.profile {
            Profile::Tagged => {
                let (l, p) = (value(leaf, at(3))?, value(proof, at(4))?);
                with_hasher!(m.alg, H => {
                    let h = head::<H>(&r, s, MerkleHead::Head).map_err(&e)?;
                    py.detach(|| merkle::merkle_verify(&Tagged::<H>::new(), &h, &l, &p))
                })
            }
            Profile::Rfc6962 => {
                let (l, p) = (bytes(leaf, at(3))?, value(proof, at(4))?);
                with_hasher!(m.alg, H => {
                    let h = head::<H>(&r, s, MerkleHead::Head).map_err(&e)?;
                    py.detach(|| merkle::merkle_verify(&Rfc6962::<H>::new(), &h, &l, &p))
                })
            }
        };
        Ok(py_bool(py, verdict.map_err(e)?))
    })
}

/// The JLVM's `merkle_consistency_verify`: the new tree extends the old one (the proof in its canonical form). Sizes
/// other than the heads' are `False`.
#[pyfunction]
fn merkle_consistency_verify(
    hashing: &Bound<'_, PyAny>,
    old_root: &Bound<'_, PyAny>,
    old_size: &Bound<'_, PyAny>,
    new_root: &Bound<'_, PyAny>,
    new_size: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let m = hashing_of(hashing, at(0))?;
        let (or, os) = (bytes(old_root, at(1))?, u64_or_extent(old_size, at(2))?);
        let (nr, ns) = (bytes(new_root, at(3))?, u64_or_extent(new_size, at(4))?);
        let p = value(proof, at(5))?;
        let e = merkle_err(py);
        let verdict = with_hasher!(m.alg, H => {
            let (o, n) = (head::<H>(&or, os, MerkleHead::OldHead).map_err(&e)?, head::<H>(&nr, ns, MerkleHead::NewHead).map_err(&e)?);
            match m.profile {
                Profile::Tagged => merkle::merkle_consistency_verify(&Tagged::<H>::new(), &o, &n, &p),
                Profile::Rfc6962 => merkle::merkle_consistency_verify(&Rfc6962::<H>::new(), &o, &n, &p),
            }
        });
        Ok(py_bool(py, verdict.map_err(e)?))
    })
}

/// A tree head from its JLVM form `{"root": bytes, "size": n}`, as `(root, size)`; `head` names which of a call's heads
/// it is (`head`, `oldHead` or `newHead`), as its refusals name it.
#[pyfunction]
#[pyo3(signature = (hashing, form, head = None))]
fn merkle_head(
    hashing: &Bound<'_, PyAny>,
    form: &Bound<'_, PyAny>,
    head: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let m = hashing_of(hashing, at(0))?;
        let v = value(form, at(1))?;
        let which = head.filter(|h| !h.is_none()).map_or(Ok(MerkleHead::Head), |h| head_name(h, at(2)))?;
        let (root, size) = with_hasher!(m.alg, H => {
            let h = TreeHead::<H>::from_value(&v, which).map_err(merkle_err(py))?;
            (h.root.as_bytes().to_vec(), h.size)
        });
        Ok(py_tuple(py, vec![py_bytes(py, &root), py_u64(py, size)?])?)
    })
}

/// A head's name, parsed by the schema's own `merkle-head` codec: another text is a `TypeMismatch`
/// (the argument at `place`; a str holding a surrogate names none).
fn head_name<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<MerkleHead, Fail<'py>> {
    let named =
        crate::boundary::text(obj, HostType::MerkleHead, place)?.map(|t| MerkleHead::from_value(&Value::text(t)));
    named.and_then(Result::ok).ok_or_else(|| place.refused(HostType::MerkleHead))
}

// ------------------------------------------------------------------------------------------------ tries

/// The trie's hash functions (trie.md section 3) over a hash.
#[pyclass(frozen, module = "dilf4s._native", name = "TrieHashing")]
pub(crate) struct PyTrieHashing {
    alg: HashAlgorithm,
}

/// How a trie's keys are validated: `fixed(n)`, exactly `n` bytes (`1..1024`), or `variable(max)`, `0..=max` bytes.
#[pyclass(frozen, module = "dilf4s._native", name = "KeyMode")]
pub(crate) struct PyKeyMode(pub(crate) KeyMode);

fn trie_err<'py>(py: Python<'py>) -> impl Fn(TrieError) -> Fail<'py> {
    move |e| e.refuse(py)
}

/// A caller's value hash, by its entry's index: one of the wrong width is `Encoding` naming it.
fn value_hash<H: Hasher>(b: &[u8], index: usize) -> Result<Digest<H>, TrieError> {
    digest_of::<H, _>(b, |error| {
        let subject = TrieDigestSubject::ValueHash { index: index64(index) };
        TrieEncodingReason::InvalidDigest { subject, error }.into()
    })
}

/// A caller's trusted root, measured (`actual` bytes) before any buffer is copied: one of another width is `Encoding`
/// naming the root, as [`trie::root_of`] refuses it.
fn trie_root_fits<H: Hasher>(actual: usize) -> Result<(), TrieError> {
    trie_digest_fits::<H>(actual, TrieDigestSubject::Root)
}

/// A caller's trie digest (`subject`), measured (`actual` bytes) before it is copied: one of another width is the
/// `Encoding` refusal the digest itself would get ([`value_hash`], [`trie::root_of`]).
fn trie_digest_fits<H: Hasher>(actual: usize, subject: TrieDigestSubject) -> Result<(), TrieError> {
    if actual == H::OUTPUT_SIZE {
        return Ok(());
    }
    let error = HashError::InvalidLength {
        algorithm: H::ALGORITHM,
        expected: index64(H::OUTPUT_SIZE),
        actual: index64(actual),
    };
    Err(TrieEncodingReason::InvalidDigest { subject, error }.into())
}

fn trie_hashing_of<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<HashAlgorithm, Fail<'py>> {
    obj.cast::<PyTrieHashing>().map(|t| t.get().alg).map_err(|_| place.refused(HostType::TrieHashing))
}

fn mode_of<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<KeyMode, Fail<'py>> {
    obj.cast::<PyKeyMode>().map(|m| m.get().0).map_err(|_| place.refused(HostType::KeyMode))
}

/// A segment: `bits` bits (an int, the argument at 0), MSB first, in `ceil(bits / 8)` bytes whose padding is zero (the
/// bytes at 1): bytes of another length, or with padding, are no segment's (a `TypeMismatch` of the bytes).
fn segment<'py>(bits: &Bound<'py, PyAny>, data: &Bound<'py, PyAny>) -> Result<Bits, Fail<'py>> {
    let n = u64_arg(bits, at(0))?;
    Bits::from_padded(n, bytes(data, at(1))?.into_owned()).ok_or_else(|| at(1).refused(HostType::Segment))
}

#[pymethods]
impl PyTrieHashing {
    /// The hash functions over a hash, SHA-256 unless named.
    #[staticmethod]
    #[pyo3(signature = (algorithm = None))]
    fn of(py: Python<'_>, algorithm: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        call(py, || Ok(Bound::new(py, Self { alg: algorithm_or_sha256(algorithm, at(0))? })?.into_any()))
    }

    /// The hash algorithm.
    #[getter]
    fn algorithm(&self) -> &'static str {
        self.alg.name()
    }

    /// The digest size in bytes.
    #[getter]
    fn size(&self) -> usize {
        self.alg.output_size()
    }

    /// The root of the empty trie.
    #[getter]
    fn empty<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        py_bytes(py, &with_hasher!(self.alg, H => TrieHashing::<H>::new().empty().as_bytes().to_vec()))
    }

    /// `valueHash(commit(v))`: the hash a trie commits for a value, as a JLVM program claims it.
    fn value_hash(&self, value: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = value.py();
        call(py, || {
            let v = crate::boundary::value(value, at(0))?;
            let alg = self.alg;
            // the commitment settled before the hashing is built, which hashes its tags
            let h = py.detach(|| {
                committable(&v)?;
                with_hasher!(alg, H => TrieHashing::<H>::new().value_of(&v).map(|d| d.as_bytes().to_vec()))
            });
            Ok(py_bytes(py, &h.map_err(|e| EncodeError::from(e).refuse(py))?))
        })
    }

    /// A leaf's hash: its segment (`bits` bits in `data`) and value hash.
    fn leaf_hash(
        &self,
        bits: &Bound<'_, PyAny>,
        data: &Bound<'_, PyAny>,
        value_hash: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = bits.py();
        call(py, || {
            let s = segment(bits, data)?;
            let v = bytes(value_hash, at(2))?;
            let h = with_hasher!(self.alg, H => TrieHashing::<H>::new().leaf(&s, &hashed::<H>(&v).map_err(hash_err(py))?).as_bytes().to_vec());
            Ok(py_bytes(py, &h))
        })
    }

    /// A branch's hash: its segment, and its value hash and children's hashes where present.
    #[pyo3(signature = (bits, data, value_hash = None, left = None, right = None))]
    fn branch_hash(
        &self,
        bits: &Bound<'_, PyAny>,
        data: &Bound<'_, PyAny>,
        value_hash: Option<&Bound<'_, PyAny>>,
        left: Option<&Bound<'_, PyAny>>,
        right: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let py = bits.py();
        call(py, || {
            let s = segment(bits, data)?;
            // one buffer passed as more than one hash is read once, and `bytes` are borrowed, not copied
            let mut reads = Reads::default();
            let (v, l, r) =
                (reads.optional(value_hash, at(2))?, reads.optional(left, at(3))?, reads.optional(right, at(4))?);
            let h = with_hasher!(self.alg, H => {
                let d = |b: &Option<Held<'_>>| b.as_ref().map(|b| hashed::<H>(reads.get(b))).transpose().map_err(hash_err(py));
                let (v, l, r) = (d(&v)?, d(&l)?, d(&r)?);
                TrieHashing::<H>::new().branch(&s, v.as_ref(), l.as_ref(), r.as_ref()).as_bytes().to_vec()
            });
            Ok(py_bytes(py, &h))
        })
    }

    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> Py<PyAny> {
        let py = other.py();
        match (other.cast::<Self>(), op) {
            (Ok(o), CompareOp::Eq) => py_bool(py, self.alg == o.get().alg).unbind(),
            (Ok(o), CompareOp::Ne) => py_bool(py, self.alg != o.get().alg).unbind(),
            _ => py.NotImplemented(),
        }
    }

    fn __repr__(&self) -> String {
        alloc::format!("TrieHashing({})", self.alg.name())
    }
}

#[pymethods]
impl PyKeyMode {
    /// `fixed(n)`: exactly `n` bytes, `1..1024`.
    #[staticmethod]
    fn fixed(n: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = n.py();
        call(py, || Ok(Bound::new(py, Self(KeyMode::fixed(u64_arg(n, at(0))?).map_err(trie_err(py))?))?.into_any()))
    }

    /// `variable(max)`: at most `max` bytes, `0..65535`.
    #[staticmethod]
    fn variable(max: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = max.py();
        call(
            py,
            || Ok(Bound::new(py, Self(KeyMode::variable(u64_arg(max, at(0))?).map_err(trie_err(py))?))?.into_any()),
        )
    }

    /// A mode from its JLVM form, `{"fixed": n}` or `{"variable": max}`.
    #[staticmethod]
    fn from_value(form: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = form.py();
        call(py, || {
            Ok(Bound::new(py, Self(KeyMode::from_value(&value(form, at(0))?).map_err(trie_err(py))?))?.into_any())
        })
    }

    /// `n` for `fixed(n)`, else `None`.
    #[getter]
    fn fixed_bytes(&self) -> Option<u16> {
        self.0.fixed_bytes()
    }

    /// `max` for `variable(max)`, else `None`.
    #[getter]
    fn variable_max(&self) -> Option<u16> {
        self.0.variable_max()
    }

    /// Checks a key's length against the mode.
    fn check_key(&self, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            self.0.check_key(&bytes(key, at(0))?).map_err(trie_err(py))?;
            Ok(py_none(py))
        })
    }

    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> Py<PyAny> {
        let py = other.py();
        match (other.cast::<Self>(), op) {
            (Ok(o), CompareOp::Eq) => py_bool(py, self.0 == o.get().0).unbind(),
            (Ok(o), CompareOp::Ne) => py_bool(py, self.0 != o.get().0).unbind(),
            _ => py.NotImplemented(),
        }
    }

    fn __hash__(&self) -> u64 {
        self.0.fixed_bytes().map_or_else(|| u64::from(self.0.variable_max().unwrap_or(0)) << 17, u64::from)
    }

    fn __repr__(&self) -> String {
        alloc::format!("KeyMode({})", self.0)
    }
}

/// A `(key, valueHash)` entry as read: its parts (checked to be bytes, not yet copied) and their measured lengths.
type HashEntry<'py> = ([Bound<'py, PyAny>; 2], [usize; 2]);

/// `(key, valueHash)` entries (a list or tuple of pairs of bytes, the argument at `place`), each part checked to be
/// bytes and measured as its entry is taken, in order, none taken past the first refused and none copied: they are
/// read through [`Reads`]. An entry that is not such a pair is refused by its place among them (`keyValueHash`).
fn hash_entries<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<Vec<HashEntry<'py>>, Fail<'py>> {
    each_item(obj, place)?
        .enumerate()
        .map(|(i, e)| {
            let entry = place.element(i);
            let [k, v] = tuple_of::<2>(&e, HostType::KeyValueHash, entry)?;
            let not_entry = |f| Fail::refused_as(f, entry, HostType::KeyValueHash);
            let lengths = [bytes_len(&k, entry).map_err(not_entry)?, bytes_len(&v, entry).map_err(not_entry)?];
            Ok(([k, v], lengths))
        })
        .collect()
}

/// A claim as read: its key (checked to be bytes, not yet copied), the key's measured length, and its value.
type Claim<'py> = (Bound<'py, PyAny>, usize, Value);

/// `(key, value)` claims (a list or tuple of pairs of bytes and a `Value`, the argument at `place`): each claim checked
/// as it is taken ([`each_item`]), none taken past one refused; each key checked to be bytes and measured, not yet
/// copied (it is read through [`Reads`]), each value read. A claim that is not such a pair is refused by its place
/// among them (`keyValue`).
fn claims<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<Vec<Claim<'py>>, Fail<'py>> {
    each_item(obj, place)?
        .enumerate()
        .map(|(i, e)| {
            let entry = place.element(i);
            let [k, v] = tuple_of::<2>(&e, HostType::KeyValue, entry)?;
            let not_entry = |f| Fail::refused_as(f, entry, HostType::KeyValue);
            let n = bytes_len(&k, entry).map_err(not_entry)?;
            Ok((k, n, value(&v, entry).map_err(not_entry)?))
        })
        .collect()
}

/// Each claim checked by its measured key ([`trie::check_measured_claims`]: its value, then its key's length, in order,
/// then the values' weight together), then the proof's weight ([`trie::check_proof_weight`], its decoding's first
/// step), before any key is copied.
fn check_claims<'py>(py: Python<'py>, m: KeyMode, es: &[Claim<'py>], proof: &Value) -> Result<(), Fail<'py>> {
    trie::check_measured_claims(m, es.iter().map(|(_, n, v)| (*n, v)))
        .and_then(|()| trie::check_proof_weight(proof))
        .map_err(trie_err(py))
}

/// The keys of `claims` (the argument at `place`), read through `reads`.
fn claim_keys<'a, 'py>(reads: &mut Reads, es: &'a [Claim<'py>], place: At) -> Result<Vec<Held<'a>>, Fail<'py>> {
    es.iter().enumerate().map(|(i, (k, _, _))| reads.read(k, place.element(i))).collect()
}

/// The keys and value hashes of `entries` (the argument at `place`), read through `reads`.
fn read_entries<'a, 'py>(
    reads: &mut Reads,
    es: &'a [HashEntry<'py>],
    place: At,
) -> Result<Vec<(Held<'a>, Held<'a>)>, Fail<'py>> {
    es.iter()
        .enumerate()
        .map(|(i, ([k, v], _))| Ok((reads.read(k, place.element(i))?, reads.read(v, place.element(i))?)))
        .collect()
}

/// The entries as building their trie refuses them, by measured lengths, before any buffer is copied: each value
/// hash's width, in order (`Encoding`, naming `ValueHash` of its index), then each key against the mode, in order
/// (`InvalidKey`).
fn entries_fit<H: Hasher>(m: KeyMode, es: &[HashEntry<'_>]) -> Result<(), TrieError> {
    es.iter().enumerate().try_for_each(|(i, (_, [_, width]))| {
        trie_digest_fits::<H>(*width, TrieDigestSubject::ValueHash { index: index64(i) })
    })?;
    es.iter().try_for_each(|(_, [n, _])| m.check_len(*n))
}

/// The root of the trie holding `(key, valueHash)` entries (later duplicates win). Every argument's type, then each
/// entry's (a pair of bytes, else `keyValueHash` at its place), then [`entries_fit`], before any buffer is copied.
#[pyfunction]
fn trie_root(hashing: &Bound<'_, PyAny>, mode: &Bound<'_, PyAny>, entries: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let alg = trie_hashing_of(hashing, at(0))?;
        let m = mode_of(mode, at(1))?;
        let es = hash_entries(entries, at(2))?;
        with_hasher!(alg, H => entries_fit::<H>(m, &es)).map_err(trie_err(py))?;
        let mut reads = Reads::default();
        let held = read_entries(&mut reads, &es, at(2))?;
        let e = trie_err(py);
        let root = with_hasher!(alg, H => {
            let typed = held.iter().enumerate().map(|(i, (k, v))| Ok((reads.get(k), value_hash::<H>(reads.get(v), i)?))).collect::<Result<Vec<_>, TrieError>>().map_err(&e)?;
            py.detach(|| trie::root_from_entries(&TrieHashing::<H>::new(), m, typed)).map_err(e)?.as_bytes().to_vec()
        });
        Ok(py_bytes(py, &root))
    })
}

/// A sequence argument with a default: absent, it holds nothing; given, it is read as given, so `None` is refused as
/// any other argument that is not a list or tuple is.
enum Given<'py> {
    Absent,
    Arg(Bound<'py, PyAny>),
}

impl<'a, 'py> FromPyObject<'a, 'py> for Given<'py> {
    type Error = core::convert::Infallible;

    fn extract(obj: Borrowed<'a, 'py, PyAny>) -> Result<Self, Self::Error> {
        Ok(Self::Arg(obj.to_owned()))
    }
}

impl<'py> Given<'py> {
    /// How many items, none read: [`count`] of what was given, else none.
    fn count(&self, place: At) -> Result<usize, Fail<'py>> {
        match self {
            Self::Absent => Ok(0),
            Self::Arg(obj) => count(obj, place),
        }
    }

    /// The items, each taken as it is reached: [`each_item`] of what was given, else none.
    fn each(self, place: At) -> Result<Box<dyn Iterator<Item = Bound<'py, PyAny>> + 'py>, Fail<'py>> {
        match self {
            Self::Absent => Ok(Box::new(core::iter::empty())),
            Self::Arg(obj) => each_item(&obj, place),
        }
    }
}

/// A list or tuple of byte strings (the argument at `place`), each checked to be bytes and measured as it is taken,
/// none taken past the first refused and none copied.
fn measured<'py>(
    items: impl Iterator<Item = Bound<'py, PyAny>>,
    place: At,
) -> Result<Vec<(Bound<'py, PyAny>, usize)>, Fail<'py>> {
    items.enumerate().map(|(i, b)| bytes_len(&b, place.element(i)).map(|n| (b, n))).collect()
}

/// Byte strings a call holds, each with its measured length.
type Measured<'py> = Vec<(Bound<'py, PyAny>, usize)>;

/// [`measured`], keeping only the first `keep`: every element checked to be bytes and measured as it is taken, and
/// counted, so a list longer than the caller's other arguments allow holds nothing in proportion to its length.
fn measured_within<'py>(
    items: impl Iterator<Item = Bound<'py, PyAny>>,
    place: At,
    keep: usize,
) -> Result<(Measured<'py>, usize), Fail<'py>> {
    items.enumerate().try_fold((Vec::new(), 0), |(mut held, _), (i, b)| {
        let n = bytes_len(&b, place.element(i))?;
        if held.len() < keep {
            held.push((b, n));
        }
        Ok((held, i.saturating_add(1)))
    })
}

/// The byte strings `bs` (the argument at `place`), read through `reads`.
fn read_measured<'a, 'py>(
    reads: &mut Reads,
    bs: &'a [(Bound<'py, PyAny>, usize)],
    place: At,
) -> Result<Vec<Held<'a>>, Fail<'py>> {
    bs.iter().enumerate().map(|(i, (b, _))| reads.read(b, place.element(i))).collect()
}

/// A range: its `from` and its `until` (`None` unbounded), as given.
type Bounds<'py> = (Bound<'py, PyAny>, Option<Bound<'py, PyAny>>);

/// A list or tuple of ranges (the argument at `place`): each a pair (`mapEntry`, at its place, otherwise, as the Java
/// binding's `Map.Entry` is refused) of `from`, bytes, and `until`, bytes or `None` (`bytes`, at its place, otherwise),
/// each checked as it is taken, none taken past the first refused and none copied.
fn ranges_of<'py>(items: impl Iterator<Item = Bound<'py, PyAny>>, place: At) -> Result<Vec<Bounds<'py>>, Fail<'py>> {
    items
        .enumerate()
        .map(|(i, r)| {
            let range = place.element(i);
            let [from, until] = tuple_of::<2>(&r, HostType::MapEntry, range)?;
            bytes_len(&from, range)?;
            let until = if until.is_none() {
                None
            } else {
                bytes_len(&until, range)?;
                Some(until)
            };
            Ok((from, until))
        })
        .collect()
}

/// The proof (its canonical form) of the trie holding `(key, valueHash)` entries (later duplicates win), answering
/// `keys`, `prefixes` and `ranges` (`(from, until)` pairs, `until` `None` unbounded), as Scala's `Trie.prove` makes it:
/// every node a query's walk reaches expanded, every other a stub. Cheap checks first, before any buffer is copied or
/// anything hashed: every argument's own type, in order; then each list's elements' types, list by list in order; then
/// each entry's value hash width (`Encoding`), each entry's key against the mode (`InvalidKey`), and each query key
/// against it (`InvalidKey`), in order, by measured lengths, as the reference refuses them (building the trie, then
/// proving). A proof over `MAX_PROOF_WEIGHT` is `TooLarge`. The trie is built and proved with the GIL released.
#[pyfunction]
#[pyo3(
    signature = (hashing, mode, entries, keys = Given::Absent, prefixes = Given::Absent, ranges = Given::Absent),
    text_signature = "(hashing, mode, entries, keys=(), prefixes=(), ranges=())"
)]
fn trie_prove<'py>(
    hashing: &Bound<'py, PyAny>,
    mode: &Bound<'py, PyAny>,
    entries: &Bound<'py, PyAny>,
    keys: Given<'py>,
    prefixes: Given<'py>,
    ranges: Given<'py>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let alg = trie_hashing_of(hashing, at(0))?;
        let m = mode_of(mode, at(1))?;
        // every argument's own type, in O(1) each, before any list's items are taken; then each list's elements, in
        // position order
        count(entries, at(2))?;
        keys.count(at(3))?;
        prefixes.count(at(4))?;
        ranges.count(at(5))?;
        let es = hash_entries(entries, at(2))?;
        let (ks, xs) = (measured(keys.each(at(3))?, at(3))?, measured(prefixes.each(at(4))?, at(4))?);
        let rs = ranges_of(ranges.each(at(5))?, at(5))?;
        let e = trie_err(py);
        // the value hashes' widths, then the entries' keys, then the query keys, each in order, by measured lengths
        with_hasher!(alg, H => entries_fit::<H>(m, &es))
            .and_then(|()| ks.iter().try_for_each(|(_, n)| m.check_len(*n)))
            .map_err(&e)?;
        // one snapshot of each buffer, however often the call names it
        let mut reads = Reads::default();
        let held = read_entries(&mut reads, &es, at(2))?;
        let (hk, hx) = (read_measured(&mut reads, &ks, at(3))?, read_measured(&mut reads, &xs, at(4))?);
        let hr = rs
            .iter()
            .enumerate()
            .map(|(i, (f, u))| Ok((reads.read(f, at(5).element(i))?, reads.optional(u.as_ref(), at(5).element(i))?)))
            .collect::<Result<Vec<_>, Fail<'_>>>()?;
        let ks: Vec<&[u8]> = hk.iter().map(|h| reads.get(h)).collect();
        let xs: Vec<&[u8]> = hx.iter().map(|h| reads.get(h)).collect();
        let rs: Vec<(&[u8], Option<&[u8]>)> =
            hr.iter().map(|(f, u)| (reads.get(f), u.as_ref().map(|u| reads.get(u)))).collect();
        let proof = with_hasher!(alg, H => {
            let typed = held.iter().enumerate().map(|(i, (k, v))| Ok((reads.get(k), value_hash::<H>(reads.get(v), i)?))).collect::<Result<Vec<_>, TrieError>>().map_err(&e)?;
            py.detach(|| {
                Trie::from_entries(&TrieHashing::<H>::new(), m, typed).and_then(|t| t.prove(&ks, &xs, &rs)).and_then(|p| p.to_value())
            })
        });
        Ok(py_value(py, proof.map_err(e)?)?)
    })
}

/// The JLVM's `trie_verify`: `key` holds `value` (committed by `commit(v)`; `None` claims absence) in the trie of
/// `root`, by the proof (its canonical form). Another trie is `False`; a proof that does not reach the key is
/// `NotCovered`.
#[pyfunction]
#[pyo3(signature = (hashing, mode, root, key, claimed, proof))]
fn trie_verify(
    hashing: &Bound<'_, PyAny>,
    mode: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
    claimed: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let alg = trie_hashing_of(hashing, at(0))?;
        let m = mode_of(mode, at(1))?;
        let (width, key_len) = (bytes_len(root, at(2))?, bytes_len(key, at(3))?);
        let v = if claimed.is_none() { Value::Null } else { value(claimed, at(4))? };
        let p = value(proof, at(5))?;
        // every argument's type, then the root's width, the key's length, the claim's weight and the proof's weight,
        // before a buffer is copied
        with_hasher!(alg, H => trie_root_fits::<H>(width))
            .and_then(|()| trie::check_measured_key(m, key_len, &v))
            .and_then(|()| trie::check_proof_weight(&p))
            .map_err(trie_err(py))?;
        let mut reads = Reads::default();
        let (r, k) = (reads.read(root, at(2))?, reads.read(key, at(3))?);
        let (r, k) = (reads.get(&r), reads.get(&k));
        let verdict =
            with_hasher!(alg, H => py.detach(|| trie::trie_verify(&TrieHashing::<H>::new(), m, r, k, &v, &p)));
        Ok(py_bool(py, verdict.map_err(trie_err(py))?))
    })
}

/// The JLVM's `trie_prefix_verify`: `entries` (key order) are exactly the trie's entries under `prefix`.
#[pyfunction]
fn trie_prefix_verify(
    hashing: &Bound<'_, PyAny>,
    mode: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    prefix: &Bound<'_, PyAny>,
    entries: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let alg = trie_hashing_of(hashing, at(0))?;
        let m = mode_of(mode, at(1))?;
        let (width, _) = (bytes_len(root, at(2))?, bytes_len(prefix, at(3))?);
        let es = claims(entries, at(4))?;
        let p = value(proof, at(5))?;
        // every argument's type, then the root's width, the claims and the proof's weight, before a buffer is copied
        with_hasher!(alg, H => trie_root_fits::<H>(width)).map_err(trie_err(py))?;
        check_claims(py, m, &es, &p)?;
        // one snapshot of each buffer, however often the call names it: the root and keys now, the prefix only to list
        let mut reads = Reads::default();
        let r = reads.read(root, at(2))?;
        let keys = claim_keys(&mut reads, &es, at(4))?;
        let verdict = with_hasher!(alg, H => {
            let claimed: Vec<(&[u8], &Value)> = keys.iter().zip(&es).map(|(k, (_, _, v))| (reads.get(k), v)).collect();
            let checked = py.detach(|| trie::ListingClaims::<H>::check(m, reads.get(&r), &claimed, &p)).map_err(trie_err(py))?;
            match py.detach(|| checked.verified(&TrieHashing::<H>::new())).map_err(trie_err(py))? {
                None => false,
                Some(listed) => {
                    let x = reads.read(prefix, at(3))?;
                    py.detach(|| listed.prefix(reads.get(&x))).map_err(trie_err(py))?
                }
            }
        });
        Ok(py_bool(py, verdict))
    })
}

/// The JLVM's `trie_range_verify`: `entries` (key order) are exactly the trie's entries in `[start, until)`; `until`
/// `None` is unbounded.
#[pyfunction]
#[pyo3(signature = (hashing, mode, root, start, until, entries, proof))]
fn trie_range_verify(
    hashing: &Bound<'_, PyAny>,
    mode: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    start: &Bound<'_, PyAny>,
    until: &Bound<'_, PyAny>,
    entries: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || {
        let alg = trie_hashing_of(hashing, at(0))?;
        let m = mode_of(mode, at(1))?;
        let (width, _) = (bytes_len(root, at(2))?, bytes_len(start, at(3))?);
        if !until.is_none() {
            bytes_len(until, at(4))?;
        }
        let es = claims(entries, at(5))?;
        let p = value(proof, at(6))?;
        // every argument's type, then the root's width, the claims and the proof's weight, before a buffer is copied
        with_hasher!(alg, H => trie_root_fits::<H>(width)).map_err(trie_err(py))?;
        check_claims(py, m, &es, &p)?;
        // one snapshot of each buffer, however often the call names it: the root and keys now, the bounds only to list
        let mut reads = Reads::default();
        let r = reads.read(root, at(2))?;
        let keys = claim_keys(&mut reads, &es, at(5))?;
        let verdict = with_hasher!(alg, H => {
            let claimed: Vec<(&[u8], &Value)> = keys.iter().zip(&es).map(|(k, (_, _, v))| (reads.get(k), v)).collect();
            let checked = py.detach(|| trie::ListingClaims::<H>::check(m, reads.get(&r), &claimed, &p)).map_err(trie_err(py))?;
            match py.detach(|| checked.verified(&TrieHashing::<H>::new())).map_err(trie_err(py))? {
                None => false,
                Some(listed) => {
                    let f = reads.read(start, at(3))?;
                    let u = if until.is_none() { None } else { Some(reads.read(until, at(4))?) };
                    py.detach(|| listed.range(reads.get(&f), u.as_ref().map(|u| reads.get(u)))).map_err(trie_err(py))?
                }
            }
        });
        Ok(py_bool(py, verdict))
    })
}

/// `(key, digest)` pairs, as bytes.
type Listed = Vec<(Vec<u8>, Vec<u8>)>;

/// What a checked trie says about a key, its digest as bytes (the boundary erases the hash).
enum Found {
    Present(Vec<u8>),
    Absent,
    NotCovered,
}

/// A partial trie checked against a trusted root: what it says about keys, prefixes and ranges.
trait CheckedTrie: Send + Sync {
    fn lookup(&self, key: &[u8]) -> Result<Found, TrieError>;
    fn prefix(&self, prefix: &[u8]) -> Result<Option<Listed>, TrieError>;
    fn range(&self, from: &[u8], until: Option<&[u8]>) -> Result<Option<Listed>, TrieError>;
    fn encode(&self) -> Result<Value, TrieError>;
}

/// A hasher whose trie proofs can be kept with what their check against a trusted root proved. The check's result
/// borrows the proof it checked, so the two are held together: the check (which hashes every node) runs once, when the
/// proof is kept, and every later answer reads that result.
trait Keeps: Hasher + Sized {
    /// The proof with its check's result.
    type Kept: Send + Sync;

    /// `proof` kept, if its check against `root` under `mode` passes; otherwise that check's refusal.
    fn keep(
        proof: TrieProof<Self>,
        hashing: &TrieHashing<Self>,
        mode: KeyMode,
        root: &Digest<Self>,
    ) -> Result<Self::Kept, TrieError>;

    /// What the kept proof's check proved.
    fn verified(kept: &Self::Kept) -> VerifiedProof<'_, Self>;

    /// The kept proof.
    fn proof(kept: &Self::Kept) -> &TrieProof<Self>;
}

/// [`Keeps`] for each `$H`, by a cell `$cell` that owns the proof beside the check's result `$verified` borrowing it.
macro_rules! keeps {
    ($($cell:ident, $verified:ident, $H:ty;)*) => {$(
        type $verified<'a> = VerifiedProof<'a, $H>;

        self_cell::self_cell!(
            struct $cell {
                owner: TrieProof<$H>,
                #[covariant]
                dependent: $verified,
            }
        );

        impl Keeps for $H {
            type Kept = $cell;

            fn keep(
                proof: TrieProof<Self>,
                hashing: &TrieHashing<Self>,
                mode: KeyMode,
                root: &Digest<Self>,
            ) -> Result<$cell, TrieError> {
                $cell::try_new(proof, |p| p.check(hashing, mode, root))
            }

            fn verified(kept: &$cell) -> VerifiedProof<'_, Self> {
                *kept.borrow_dependent()
            }

            fn proof(kept: &$cell) -> &TrieProof<Self> {
                kept.borrow_owner()
            }
        }
    )*};
}

// every hasher of `with_hasher`
keeps! {
    KeptSha256, VerifiedSha256, dilf4s_core::hash::Sha256;
    KeptSha512, VerifiedSha512, dilf4s_core::hash::Sha512;
    KeptSha3_256, VerifiedSha3_256, dilf4s_core::hash::Sha3_256;
    KeptSha3_512, VerifiedSha3_512, dilf4s_core::hash::Sha3_512;
    KeptKeccak256, VerifiedKeccak256, dilf4s_core::hash::Keccak256;
    KeptBlake2b256, VerifiedBlake2b256, dilf4s_core::hash::Blake2b256;
    KeptBlake2b512, VerifiedBlake2b512, dilf4s_core::hash::Blake2b512;
}

/// A proof checked once against its trusted root, with the mode its keys are checked against.
struct Checked<H: Keeps> {
    mode: KeyMode,
    kept: H::Kept,
}

impl<H: Keeps> Checked<H> {
    /// `proof` checked against `root` under `mode`: the only place its nodes are hashed.
    fn new(proof: TrieProof<H>, hashing: &TrieHashing<H>, mode: KeyMode, root: &Digest<H>) -> Result<Self, TrieError> {
        H::keep(proof, hashing, mode, root).map(|kept| Checked { mode, kept })
    }
}

fn listing<H: Hasher>(l: Option<Vec<(Vec<u8>, Digest<H>)>>) -> Option<Listed> {
    l.map(|es| es.into_iter().map(|(k, v)| (k, v.as_bytes().to_vec())).collect())
}

impl<H: Keeps> CheckedTrie for Checked<H> {
    fn lookup(&self, key: &[u8]) -> Result<Found, TrieError> {
        self.mode.path(key)?;
        Ok(match H::verified(&self.kept).lookup(key) {
            Lookup::Present(h) => Found::Present(h.as_bytes().to_vec()),
            Lookup::Absent => Found::Absent,
            Lookup::NotCovered => Found::NotCovered,
        })
    }

    fn prefix(&self, prefix: &[u8]) -> Result<Option<Listed>, TrieError> {
        Ok(listing(H::verified(&self.kept).prefix(prefix)))
    }

    fn range(&self, from: &[u8], until: Option<&[u8]>) -> Result<Option<Listed>, TrieError> {
        Ok(listing(H::verified(&self.kept).range(from, until)))
    }

    fn encode(&self) -> Result<Value, TrieError> {
        H::proof(&self.kept).to_value()
    }
}

/// A partial trie checked against a trusted root (`trie_check`).
#[pyclass(frozen, module = "dilf4s._native", name = "VerifiedTrieProof")]
pub(crate) struct PyVerifiedTrie(Box<dyn CheckedTrie>);

fn py_listing(py: Python<'_>, l: Option<Listed>) -> PyResult<Bound<'_, PyAny>> {
    match l {
        None => instance(py, Module::ProofTypes, "NotCovered", &[]),
        Some(es) => {
            let pairs = es
                .iter()
                .map(|(k, v)| py_tuple(py, vec![py_bytes(py, k), py_bytes(py, v)]))
                .collect::<PyResult<Vec<_>>>()?;
            py_tuple(py, pairs)
        }
    }
}

#[pymethods]
impl PyVerifiedTrie {
    /// What the proof says about `key` (checked against the mode): `Present(value_hash)`, `Absent()` or `NotCovered()`.
    fn lookup(&self, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            let k = bytes(key, at(0))?;
            let found = match self.0.lookup(&k).map_err(trie_err(py))? {
                Found::Present(h) => instance(py, Module::ProofTypes, "Present", &[("value_hash", py_bytes(py, &h))])?,
                Found::Absent => instance(py, Module::ProofTypes, "Absent", &[])?,
                Found::NotCovered => instance(py, Module::ProofTypes, "NotCovered", &[])?,
            };
            Ok(found)
        })
    }

    /// Every `(key, valueHash)` under `prefix` in key order, or `NotCovered()` if the proof does not cover it all.
    fn prefix(&self, prefix: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = prefix.py();
        call(py, || Ok(py_listing(py, self.0.prefix(&bytes(prefix, at(0))?).map_err(trie_err(py))?)?))
    }

    /// Every `(key, valueHash)` in `[start, until)` (`until` `None` is unbounded), or `NotCovered()`.
    #[pyo3(signature = (start, until = None))]
    fn range(&self, start: &Bound<'_, PyAny>, until: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        let py = start.py();
        call(py, || {
            let f = bytes(start, at(0))?;
            let u = until.filter(|u| !u.is_none()).map(|u| bytes(u, at(1))).transpose()?;
            Ok(py_listing(py, self.0.range(&f, u.as_deref()).map_err(trie_err(py))?)?)
        })
    }

    /// The proof's canonical form.
    fn encode(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || Ok(py_value(py, self.0.encode().map_err(trie_err(py))?)?))
    }
}

/// Checks a partial trie (its canonical form) against `mode` and a trusted root: every failure is an error,
/// `RootMismatch` included. With `verdict`, a root mismatch is `None` instead.
fn trie_checked<'py>(
    hashing: &Bound<'py, PyAny>,
    mode: &Bound<'py, PyAny>,
    root: &Bound<'py, PyAny>,
    proof: &Bound<'py, PyAny>,
    verdict: bool,
) -> Answer<'py> {
    let py = hashing.py();
    let alg = trie_hashing_of(hashing, at(0))?;
    let m = mode_of(mode, at(1))?;
    let r = bytes(root, at(2))?;
    let p = value(proof, at(3))?;
    let e = trie_err(py);
    let checked: Option<Box<dyn CheckedTrie>> = with_hasher!(alg, H => {
        let hashing = TrieHashing::<H>::new();
        // cheap checks first: the caller's root (a wrong width is `Encoding`, naming the root), then the proof
        let root = trie::root_of::<H>(&r).map_err(&e)?;
        let proof = TrieProof::<H>::from_value(&p).map_err(&e)?;
        match Checked::<H>::new(proof, &hashing, m, &root) {
            Ok(checked) => {
                let c: Box<dyn CheckedTrie> = Box::new(checked);
                Some(c)
            }
            Err(TrieError::RootMismatch { .. }) if verdict => None,
            Err(x) => return Err(e(x)),
        }
    });
    match checked {
        Some(c) => Ok(Bound::new(py, PyVerifiedTrie(c))?.into_any()),
        None => Ok(py_none(py)),
    }
}

/// trie.md section 4: the proof (canonical form) checked against `mode` and `root`; every failure an error.
#[pyfunction]
fn trie_check(
    hashing: &Bound<'_, PyAny>,
    mode: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || trie_checked(hashing, mode, root, proof, false))
}

/// As `trie_check`, with a root mismatch as `None`: a well-formed proof of another trie.
#[pyfunction]
fn trie_verify_proof(
    hashing: &Bound<'_, PyAny>,
    mode: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = hashing.py();
    call(py, || trie_checked(hashing, mode, root, proof, true))
}

// ------------------------------------------------------------------------------------------------ Poseidon

fn poseidon_err<'py>(py: Python<'py>) -> impl Fn(PoseidonError) -> Fail<'py> {
    move |e| e.refuse(py)
}

fn pmt_err<'py>(py: Python<'py>) -> impl Fn(PoseidonMerkleError) -> Fail<'py> {
    move |e| e.refuse(py)
}

/// The bit length of a Python `int`'s magnitude, by `int`'s own `bit_length`: what a refusal names beside the sign
/// (conformance.md section 8), so -1 has 1 bit and -2**k has k + 1.
fn magnitude_bits<'py>(obj: &Bound<'py, PyAny>) -> Result<u64, Fail<'py>> {
    let int_type = obj.py().get_type::<pyo3::types::PyInt>();
    Ok(int_type.getattr("bit_length")?.call1((obj,))?.extract()?)
}

/// Whether an `int` is negative, by `int`'s own comparison, never a subclass's, and without converting it.
fn negative<'py>(obj: &Bound<'py, PyAny>) -> Result<bool, Fail<'py>> {
    let int_type = obj.py().get_type::<pyo3::types::PyInt>();
    Ok(int_type.getattr("__lt__")?.call1((obj, 0))?.extract()?)
}

/// A BN254 scalar field element: an `int` in `[0, r)`, else `NonCanonical` with its bit length; anything but an `int`
/// is a `TypeMismatch` (`fr`).
fn fr<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<Fr, Fail<'py>> {
    fr_kind(obj, place)?;
    fr_of_int(obj, place)?.map_err(poseidon_err(obj.py()))
}

/// Whether a field element argument is of its host type (an `int`, else a `TypeMismatch`, `fr`), without reading it:
/// for a call that checks every argument's type before it reads any as a field element.
fn fr_kind<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<(), Fail<'py>> {
    if is_int(obj) { Ok(()) } else { Err(place.refused(HostType::Fr)) }
}

/// An `int` (the caller has checked it is one) as a field element, or Poseidon's refusal of it: `NonCanonical`, by its
/// sign and bit length, outside `[0, r)`, a wide one never converted.
fn fr_of_int<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<Result<Fr, PoseidonError>, Fail<'py>> {
    Ok(match bigint(obj, place, 512)? {
        Some(n) => poseidon::fr_from_int(&n),
        None => Err(PoseidonError::NonCanonical { negative: negative(obj)?, bits: magnitude_bits(obj)? }),
    })
}

fn py_fr(py: Python<'_>, x: Fr) -> PyResult<Bound<'_, PyAny>> {
    py_int(py, &poseidon::fr_to_int(x))
}

/// At most `max` field elements, or the count of more, refused by it before any element is read (as TypeScript's
/// `frsArg`): Rust refuses more by their count alone.
fn frs_within<'py>(obj: &Bound<'py, PyAny>, place: At, max: usize) -> Result<Result<Vec<Fr>, u64>, Fail<'py>> {
    match items_within(obj, place, max)? {
        Ok(xs) => {
            // every element's type before any is read as a field element
            for (i, x) in xs.iter().enumerate() {
                fr_kind(x, place.element(i))?;
            }
            xs.iter().enumerate().map(|(i, x)| fr(x, place.element(i))).collect::<Result<Vec<_>, _>>().map(Ok)
        }
        Err(n) => Ok(Err(u64::try_from(n).unwrap_or(u64::MAX))),
    }
}

/// Poseidon (circomlib's parameters) of one to four field elements; more are refused by their count, unread.
#[pyfunction]
fn poseidon_hash(inputs: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = inputs.py();
    call(py, || {
        let max = poseidon::MAX_INPUTS;
        let xs = frs_within(inputs, at(0), max)?.map_err(|count| {
            PoseidonError::InputCount { count, max: u64::try_from(max).unwrap_or(u64::MAX) }.refuse(py)
        })?;
        Ok(py_fr(py, poseidon::hash(&xs).map_err(poseidon_err(py))?)?)
    })
}

/// The Poseidon Merkle tree's node compression: Poseidon of two elements.
#[pyfunction]
fn poseidon_compress(left: &Bound<'_, PyAny>, right: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = left.py();
    call(py, || {
        // both arguments' types before either is read as a field element
        fr_kind(left, at(0))?;
        fr_kind(right, at(1))?;
        Ok(py_fr(py, poseidon::compress(fr(left, at(0))?, fr(right, at(1))?))?)
    })
}

/// A field element from 32 big-endian bytes, which must be below `r`.
#[pyfunction]
fn fr_from_bytes(data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = data.py();
    call(py, || Ok(py_fr(py, poseidon::fr_from_be_bytes(&bytes(data, at(0))?).map_err(poseidon_err(py))?)?))
}

/// A field element's 32 big-endian bytes.
#[pyfunction]
fn fr_to_bytes(x: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = x.py();
    call(py, || Ok(py_bytes(py, &poseidon::fr_to_be_bytes(fr(x, at(0))?))))
}

/// A Poseidon Merkle proof (zk.md section 4): a leaf's position and its siblings from the leaf up.
#[pyclass(frozen, module = "dilf4s._native", name = "PoseidonMerkleProof")]
pub(crate) struct PyPoseidonProof(PoseidonMerkleProof);

fn pmt_of<'a, 'py>(obj: &'a Bound<'py, PyAny>, place: At) -> Result<&'a PoseidonMerkleProof, Fail<'py>> {
    obj.cast::<PyPoseidonProof>().map(|p| &p.get().0).map_err(|_| place.refused(HostType::PoseidonMerkleProof))
}

#[pymethods]
impl PyPoseidonProof {
    /// A proof of a position (below `2**depth`) and its siblings, at most `MAX_DEPTH` of them. The position is refused
    /// against the siblings' number before any sibling is read as a field element.
    #[staticmethod]
    fn of(position: &Bound<'_, PyAny>, siblings: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = position.py();
        call(py, || {
            // the position's type, sign and width by `int`'s own methods: it is converted only once it fits; an int
            // from 0, of any width, is its type
            if !is_int(position) || negative(position)? {
                return Err(at(0).refused(HostType::Natural));
            }
            let bits = magnitude_bits(position)?;
            let outside = |depth: usize| {
                let depth = u64::try_from(depth).unwrap_or(u64::MAX);
                PoseidonMerkleError::Position { negative: false, position_bits: bits, depth }.refuse(py)
            };
            // past MAX_DEPTH siblings Rust refuses the depth whatever they are, so they are refused by their count
            let items = items_within(siblings, at(1), dilf4s_proofs::poseidon::merkle::MAX_DEPTH)?.map_err(outside)?;
            // each sibling an int (the boundary's type), then the position against their number, an O(1) check, before
            // any is converted or read as a field element (conformance.md's decoding order)
            if let Some(i) = items.iter().position(|x| !is_int(x)) {
                return Err(at(1).element(i).refused(HostType::Fr));
            }
            if u64::try_from(items.len()).is_ok_and(|d| bits > d) {
                return Err(outside(items.len()));
            }
            let p = bigint(position, at(0), bits)?.and_then(|p| p.to_biguint()).ok_or_else(|| outside(items.len()))?;
            let s = items.iter().enumerate().map(|(i, x)| fr(x, at(1).element(i))).collect::<Result<Vec<_>, _>>()?;
            Ok(Bound::new(py, Self(PoseidonMerkleProof::new(p, s).map_err(pmt_err(py))?))?.into_any())
        })
    }

    /// A proof from its canonical form `{"position": n, "siblings": [...]}`.
    #[staticmethod]
    fn decode(form: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = form.py();
        call(py, || {
            Ok(Bound::new(py, Self(PoseidonMerkleProof::from_value(&value(form, at(0))?).map_err(pmt_err(py))?))?
                .into_any())
        })
    }

    /// The position.
    #[getter]
    fn position<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        py_int(py, &BigInt::from(self.0.position().clone()))
    }

    /// The siblings, from the leaf up.
    #[getter]
    fn siblings<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        py_tuple(py, self.0.siblings().iter().map(|s| py_fr(py, *s)).collect::<PyResult<Vec<_>>>()?)
    }

    /// The depth: the number of siblings.
    #[getter]
    fn depth(&self) -> usize {
        self.0.depth()
    }

    /// The canonical form.
    fn encode(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || Ok(py_value(py, self.0.to_value().map_err(pmt_err(py))?)?))
    }

    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> Py<PyAny> {
        let py = other.py();
        match (other.cast::<Self>(), op) {
            (Ok(o), CompareOp::Eq) => py_bool(py, self.0 == o.get().0).unbind(),
            (Ok(o), CompareOp::Ne) => py_bool(py, self.0 != o.get().0).unbind(),
            _ => py.NotImplemented(),
        }
    }
}

/// The root a leaf and its proof hash to.
#[pyfunction]
fn poseidon_merkle_root(leaf: &Bound<'_, PyAny>, proof: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = leaf.py();
    call(py, || {
        // the proof's type before the leaf is read as a field element
        fr_kind(leaf, at(0))?;
        let p = pmt_of(proof, at(1))?;
        Ok(py_fr(py, dilf4s_proofs::poseidon::merkle::compute_root(fr(leaf, at(0))?, p))?)
    })
}

/// A tree's depth (the argument at `place`): an int (else a `TypeMismatch`, `integer`) in `1..=MAX_DEPTH`, else
/// `Depth`, naming the int by its sign and bit length. A verifier reads it once every argument's host type is checked,
/// before the leaf, the proof's path and the root.
fn pmt_depth<'py>(depth: &Bound<'py, PyAny>, place: At) -> Result<usize, Fail<'py>> {
    let py = depth.py();
    let d = i64_saturating_arg(depth, place)?;
    if let Some(n) = usize::try_from(d).ok().filter(|n| (1..=dilf4s_proofs::poseidon::merkle::MAX_DEPTH).contains(n)) {
        Ok(n)
    } else {
        let (negative, depth_bits) = (negative(depth)?, magnitude_bits(depth)?);
        Err(PoseidonMerkleError::Depth { negative, depth_bits }.refuse(py))
    }
}

/// Whether the leaf is at the proof's position in the tree of `depth` under `root`: the depth is the caller's, never
/// the proof's; a proof with another number of siblings is `DepthMismatch`.
#[pyfunction]
fn poseidon_verify_inclusion(
    leaf: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    depth: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = leaf.py();
    call(py, || {
        // every argument's host type, in argument order (conformance.md section 5); then the depth, then the path's
        // length (zk.md section 4), before the leaf or the root is read as a field element
        fr_kind(leaf, at(0))?;
        let p = pmt_of(proof, at(1))?;
        fr_kind(root, at(2))?;
        let d = pmt_depth(depth, at(3))?;
        dilf4s_proofs::poseidon::merkle::check_depth(p.depth(), d).map_err(pmt_err(py))?;
        let (l, r) = (fr(leaf, at(0))?, fr(root, at(2))?);
        Ok(py_bool(py, dilf4s_proofs::poseidon::merkle::verify_inclusion(l, p, r, d).map_err(pmt_err(py))?))
    })
}

/// Whether the proof's position is empty (the zero leaf) in the tree of `depth` under `root`, refused as
/// `poseidon_verify_inclusion` refuses.
#[pyfunction]
fn poseidon_verify_absence(
    proof: &Bound<'_, PyAny>,
    root: &Bound<'_, PyAny>,
    depth: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = proof.py();
    call(py, || {
        // every argument's host type, in argument order; then the depth, then the path's length, before the root is
        // read as a field element
        let p = pmt_of(proof, at(0))?;
        fr_kind(root, at(1))?;
        let d = pmt_depth(depth, at(2))?;
        dilf4s_proofs::poseidon::merkle::check_depth(p.depth(), d).map_err(pmt_err(py))?;
        let r = fr(root, at(1))?;
        Ok(py_bool(py, dilf4s_proofs::poseidon::merkle::verify_absence(p, r, d).map_err(pmt_err(py))?))
    })
}

/// The empty subtrees' roots, from the leaf (0) up to `depth`, a depth read as the verifiers read theirs: an int (else
/// a `TypeMismatch`, `integer`) in `1..=MAX_DEPTH`, else `Depth`, as the TypeScript and Java SDKs refuse it. Rust's
/// `zero_hashes` checks nothing, so the depth is checked here, before it is called.
#[pyfunction]
fn poseidon_zero_hashes(depth: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = depth.py();
    call(py, || {
        let d = pmt_depth(depth, at(0))?;
        let zs = dilf4s_proofs::poseidon::merkle::zero_hashes(d);
        Ok(py_tuple(py, zs.into_iter().map(|z| py_fr(py, z)).collect::<PyResult<Vec<_>>>()?)?)
    })
}

/// The root of the sparse tree of `depth` holding `entries` (zk.md section 4, "Building"): `(position, leaf)` pairs, a
/// list or tuple of them, applied in order, a later entry for a position replacing an earlier one and a later 0
/// emptying it. Cheap checks first: each argument's own type (the depth an `int`, `integer`; the entries a list or
/// tuple, `array`); then the depth's range, as the verifiers read theirs (`Depth` outside `1..=MAX_DEPTH`); then every
/// entry's type (a pair of ints, else a `TypeMismatch`, `positionedLeaf`, at its place); then every leaf as a field
/// element (`Encoding`, `Element` naming the entry, with Poseidon's `NonCanonical`), then each position against
/// `2**depth` (`Position`, by its sign and bit length, one outside refused before it is converted to an unbounded
/// integer), each in order, as the reference's binding reads its entries' leaves and then inserts them. Each entry is
/// checked as it is taken, none past the first refused. The tree is built with the GIL released.
#[pyfunction]
fn poseidon_tree_root(depth: &Bound<'_, PyAny>, entries: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = depth.py();
    call(py, || {
        if !is_int(depth) {
            return Err(at(0).refused(HostType::Integer));
        }
        count(entries, at(1))?;
        let d = pmt_depth(depth, at(0))?;
        // each entry checked as it is taken, none taken past the first refused
        let es = each_item(entries, at(1))?
            .enumerate()
            .map(|(i, e)| {
                let entry = at(1).element(i);
                let [p, l] = tuple_of::<2>(&e, HostType::PositionedLeaf, entry)?;
                if is_int(&p) && is_int(&l) { Ok([p, l]) } else { Err(entry.refused(HostType::PositionedLeaf)) }
            })
            .collect::<Result<Vec<_>, Fail<'_>>>()?;
        let leaves = es
            .iter()
            .enumerate()
            .map(|(i, [_, l])| {
                fr_of_int(l, at(1).element(i))?.map_err(|error| {
                    let subject = PoseidonElementSubject::Entry { index: index64(i) };
                    PoseidonMerkleError::from(PoseidonEncodingReason::Element { subject, error }).refuse(py)
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let bound = u64::try_from(d).unwrap_or(u64::MAX);
        let outside = |negative, position_bits| {
            PoseidonMerkleError::Position { negative, position_bits, depth: bound }.refuse(py)
        };
        let positions = es
            .iter()
            .enumerate()
            .map(|(i, [p, _])| {
                // by the sign and bit length first: one outside the tree is refused before it is converted to an
                // unbounded integer
                let place = at(1).element(i);
                let (negative, bits) = match u64_or_extent(p, place)? {
                    Ok(n) => (false, u64::from(u64::BITS.saturating_sub(n.leading_zeros()))),
                    Err(extent) => extent,
                };
                if negative || bits > bound {
                    return Err(outside(negative, bits));
                }
                // non-negative and at most `depth` bits wide: its magnitude is the position
                Ok(bigint(p, place, bits)?.ok_or_else(|| outside(negative, bits))?.into_parts().1)
            })
            .collect::<Result<Vec<_>, Fail<'_>>>()?;
        let placed: Vec<_> = positions.into_iter().zip(leaves).collect();
        let root = py.detach(|| dilf4s_proofs::poseidon::merkle::tree_root(d, placed)).map_err(pmt_err(py))?;
        Ok(py_fr(py, root)?)
    })
}

// ------------------------------------------------------------------------------------------------ BN254, Groth16, SP1

fn zk_err<'py>(py: Python<'py>) -> impl Fn(ZkError) -> Fail<'py> {
    move |e| e.refuse(py)
}

fn groth16_err<'py>(py: Python<'py>) -> impl Fn(Groth16Error) -> Fail<'py> {
    move |e| e.refuse(py)
}

/// EIP-196 `ECADD` of two 64-byte G1 points. Both widths are measured before either buffer is copied.
#[pyfunction]
fn bn254_add(a: &Bound<'_, PyAny>, b: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = a.py();
    call(py, || {
        zk::add_widths(bytes_len(a, at(0))?, bytes_len(b, at(1))?).map_err(zk_err(py))?;
        Ok(py_bytes(py, &zk::add(&bytes(a, at(0))?, &bytes(b, at(1))?).map_err(zk_err(py))?))
    })
}

/// EIP-196 `ECMUL` of a 64-byte G1 point by a 32-byte scalar. Both widths are measured before either buffer is copied.
#[pyfunction]
fn bn254_mul(point: &Bound<'_, PyAny>, scalar: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = point.py();
    call(py, || {
        zk::mul_widths(bytes_len(point, at(0))?, bytes_len(scalar, at(1))?).map_err(zk_err(py))?;
        let (p, k) = (bytes(point, at(0))?, bytes(scalar, at(1))?);
        Ok(py_bytes(py, &py.detach(|| zk::mul(&p, &k)).map_err(zk_err(py))?))
    })
}

/// EIP-197's pairing check over `(G1, G2)` pairs (64 and 128 bytes): whether the product of the pairings is one. The
/// GIL is released while it runs.
#[pyfunction]
fn bn254_pairing(pairs: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = pairs.py();
    call(py, || {
        // each pair checked as it is taken and measured, none copied, none taken past one refused; every width before
        // any is read (zk.md section 1); then read once each (shared buffers once in all). One that is not a pair of
        // bytes is refused by its place among them (`pointPair`)
        let parts = each_item(pairs, at(0))?
            .enumerate()
            .map(|(i, p)| {
                let pair = at(0).element(i);
                let [a, b] = tuple_of::<2>(&p, HostType::PointPair, pair)?;
                let not_pair = |f| Fail::refused_as(f, pair, HostType::PointPair);
                let widths = (bytes_len(&a, pair).map_err(not_pair)?, bytes_len(&b, pair).map_err(not_pair)?);
                Ok(([a, b], widths))
            })
            .collect::<Result<Vec<_>, Fail<'_>>>()?;
        zk::pairing_widths(parts.iter().map(|(_, w)| *w)).map_err(zk_err(py))?;
        let parts: Vec<_> = parts.into_iter().map(|(p, _)| p).collect();
        let mut reads = Reads::default();
        let held = parts
            .iter()
            .map(|[a, b]| Ok((reads.read(a, at(0))?, reads.read(b, at(0))?)))
            .collect::<Result<Vec<_>, Fail<'_>>>()?;
        let borrowed: Vec<(&[u8], &[u8])> = held.iter().map(|(a, b)| (reads.get(a), reads.get(b))).collect();
        Ok(py_bool(py, py.detach(|| zk::pairing(&borrowed)).map_err(zk_err(py))?))
    })
}

/// A Groth16 verifying key over BN254: every point finite.
#[pyclass(frozen, module = "dilf4s._native", name = "Groth16VerifyingKey")]
pub(crate) struct PyGroth16Key(groth16::VerifyingKey);

/// `Malformed`: `subject` (the IC point or input at `index`) is `actual` bytes wide, not `N`.
fn width_refusal<const N: usize>(
    py: Python<'_>,
    subject: Groth16Subject,
    index: Option<usize>,
    actual: usize,
) -> Fail<'_> {
    let width = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    Groth16Error::Malformed {
        reason: Groth16MalformedReason::Width {
            subject,
            index: index.map(width),
            expected: width(N),
            actual: width(actual),
        },
    }
    .refuse(py)
}

/// `obj`'s `N` bytes (the argument at `place`), or `Malformed`: `subject` (the IC point or input at `index`) is another
/// width.
fn fixed<'py, const N: usize>(
    obj: &Bound<'py, PyAny>,
    place: At,
    subject: Groth16Subject,
    index: Option<usize>,
) -> Result<[u8; N], Fail<'py>> {
    let py = obj.py();
    // measured first: a buffer of another width is refused by its length, never copied
    let n = bytes_len(obj, place)?;
    if n != N {
        return Err(width_refusal::<N>(py, subject, index, n));
    }
    let b = bytes(obj, place)?;
    <[u8; N]>::try_from(b.as_ref()).map_err(|_| width_refusal::<N>(py, subject, index, b.len()))
}

/// The buffers [`measured`] took, each length against `N`, in order (`Malformed` `Width` of `subject` at its index),
/// before any is copied.
fn of_width<'py, const N: usize>(
    py: Python<'py>,
    held: Vec<(Bound<'py, PyAny>, usize)>,
    subject: Groth16Subject,
) -> Result<Vec<Bound<'py, PyAny>>, Fail<'py>> {
    match held.iter().enumerate().find(|(_, (_, n))| *n != N) {
        Some((i, (_, n))) => Err(width_refusal::<N>(py, subject, Some(i), *n)),
        None => Ok(held.into_iter().map(|(e, _)| e).collect()),
    }
}

#[pymethods]
impl PyGroth16Key {
    /// A key from its points: `alpha` (G1, 64 bytes), `beta`, `gamma` and `delta` (G2, 128 bytes), and `ic`, `IC_0`
    /// then one G1 point per public input.
    #[staticmethod]
    fn from_bytes(
        alpha: &Bound<'_, PyAny>,
        beta: &Bound<'_, PyAny>,
        gamma: &Bound<'_, PyAny>,
        delta: &Bound<'_, PyAny>,
        ic: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = alpha.py();
        call(py, || {
            // every argument's host type first, each IC point's among them, then the widths in argument order
            for (p, i) in [(alpha, 0), (beta, 1), (gamma, 2), (delta, 3)] {
                bytes_len(p, at(i))?;
            }
            let ic = measured(each_item(ic, at(4))?, at(4))?;
            let a = fixed::<64>(alpha, at(0), Groth16Subject::Alpha, None)?;
            let (b, g, d) = (
                fixed::<128>(beta, at(1), Groth16Subject::Beta, None)?,
                fixed::<128>(gamma, at(2), Groth16Subject::Gamma, None)?,
                fixed::<128>(delta, at(3), Groth16Subject::Delta, None)?,
            );
            // each distinct IC point read once, in the order first met; Rust refuses the header, then the first point
            // that fails, and a repeat of a point that passes passes, so the key of the distinct points refuses as the
            // full key would, and only a key that passes is built from every reference
            let objs = of_width::<64>(py, ic, Groth16Subject::Ic)?;
            let mut first_at: BTreeMap<usize, usize> = BTreeMap::new();
            let mut distinct: Vec<[u8; 64]> = Vec::new();
            let mut positions: Vec<usize> = Vec::with_capacity(objs.len());
            // each distinct point's first position in the caller's list, which a refusal of it names
            let mut first_positions: Vec<u64> = Vec::new();
            for (i, p) in objs.iter().enumerate() {
                let found = if let Some(&found) = first_at.get(&p.as_ptr().addr()) {
                    found
                } else {
                    distinct.push(fixed::<64>(p, at(4).element(i), Groth16Subject::Ic, Some(i))?);
                    first_positions.push(u64::try_from(i).unwrap_or(u64::MAX));
                    let found = distinct.len().saturating_sub(1);
                    first_at.insert(p.as_ptr().addr(), found);
                    found
                };
                positions.push(found);
            }
            let in_the_callers_list = |e: Groth16Error| match e {
                Groth16Error::Malformed {
                    reason: Groth16MalformedReason::KeyIdentity { point: Groth16KeyPoint::Ic, index: Some(d) },
                } => Groth16Error::Malformed {
                    reason: Groth16MalformedReason::KeyIdentity {
                        point: Groth16KeyPoint::Ic,
                        index: usize::try_from(d).ok().and_then(|d| first_positions.get(d).copied()),
                    },
                },
                other => other,
            };
            let once = groth16::VerifyingKey::from_bytes(&a, &b, &g, &d, &distinct)
                .map_err(in_the_callers_list)
                .map_err(groth16_err(py))?;
            let key = if distinct.len() == positions.len() {
                once
            } else {
                let points: Vec<[u8; 64]> = positions.iter().filter_map(|&at| distinct.get(at).copied()).collect();
                groth16::VerifyingKey::from_bytes(&a, &b, &g, &d, &points).map_err(groth16_err(py))?
            };
            Ok(Bound::new(py, Self(key))?.into_any())
        })
    }

    /// SP1's Groth16 verifying key (`SP1VerifierGroth16.sol`, circuit v6.1.0).
    #[staticmethod]
    fn sp1(py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || Ok(Bound::new(py, Self(groth16::sp1::verifying_key().map_err(groth16_err(py))?))?.into_any()))
    }

    /// The number of public inputs a proof under this key takes.
    #[getter]
    fn public_inputs(&self) -> usize {
        self.0.public_inputs()
    }
}

/// Groth16 verification over BN254: the 256-byte proof `A || B || C` against the key and the public inputs (32-byte
/// big-endian words). `None` when it verifies; `PairingCheckFailed` when it does not. The GIL is released while it
/// runs.
#[pyfunction]
fn groth16_verify(key: &Bound<'_, PyAny>, proof: &Bound<'_, PyAny>, inputs: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        let k = &key.cast::<PyGroth16Key>().map_err(|_| at(0).refused(HostType::Groth16VerifyingKey))?.get().0;
        // every argument's host type first, each input's among them (none copied, none kept past the key's number);
        // then zk.md section 2's order: the proof's width (measured, so a refusal copies nothing) and its own checks,
        // the inputs' number, then each input's width, before Rust reads them
        bytes_len(proof, at(1))?;
        let n = k.public_inputs();
        let (held, m) = measured_within(each_item(inputs, at(2))?, at(2), n)?;
        let p = fixed::<{ groth16::PROOF_BYTES }>(proof, at(1), Groth16Subject::Proof, None)?;
        groth16::check_proof(&p).map_err(groth16_err(py))?;
        if m != n {
            let width = |c: usize| u64::try_from(c).unwrap_or(u64::MAX);
            return Err(Groth16Error::Malformed {
                reason: Groth16MalformedReason::InputCount { expected: width(n), actual: width(m) },
            }
            .refuse(py));
        }
        let words = of_width::<32>(py, held, Groth16Subject::Input)?
            .iter()
            .enumerate()
            .map(|(i, w)| fixed::<32>(w, at(2).element(i), Groth16Subject::Input, Some(i)))
            .collect::<Result<Vec<_>, _>>()?;
        py.detach(|| groth16::verify(k, &p, &words)).map_err(groth16_err(py))?;
        Ok(py_none(py))
    })
}

/// SP1's Groth16 verifier: the program with key `program_vkey` (32 bytes) committed `public_values`, by the
/// 256-byte `proof` (selector, exit code, VK root, nonce, then the Groth16 proof). `None` when it verifies.
#[pyfunction]
fn sp1_verify(
    program_vkey: &Bound<'_, PyAny>,
    public_values: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = program_vkey.py();
    call(py, || {
        // every argument's type, then the two widths, measured so a refusal copies nothing; then each read once
        let (k, _, p) = (bytes_len(program_vkey, at(0))?, bytes_len(public_values, at(1))?, bytes_len(proof, at(2))?);
        groth16::sp1::widths(k, p).map_err(groth16_err(py))?;
        let mut reads = Reads::default();
        let (k, v, p) =
            (reads.read(program_vkey, at(0))?, reads.read(public_values, at(1))?, reads.read(proof, at(2))?);
        let (k, v, p) = (reads.get(&k), reads.get(&v), reads.get(&p));
        py.detach(|| groth16::sp1::verify(k, v, p)).map_err(groth16_err(py))?;
        Ok(py_none(py))
    })
}

/// `sha256(public_values)` with its top three bits cleared: the public input SP1 commits.
#[pyfunction]
fn sp1_hash_public_values(public_values: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = public_values.py();
    call(py, || Ok(py_bytes(py, &groth16::sp1::hash_public_values(&bytes(public_values, at(0))?))))
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyMerkleHashing>()?;
    m.add_class::<PyInclusionProof>()?;
    m.add_class::<PyConsistencyProof>()?;
    m.add_class::<PyTrieHashing>()?;
    m.add_class::<PyKeyMode>()?;
    m.add_class::<PyVerifiedTrie>()?;
    m.add_class::<PyPoseidonProof>()?;
    m.add_class::<PyGroth16Key>()?;
    m.add_function(wrap_pyfunction!(merkle_root, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_inclusion_proof, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_consistency_proof, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_check_inclusion, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_verify_inclusion, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_check_consistency, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_verify_consistency, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_verify, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_consistency_verify, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_head, m)?)?;
    m.add_function(wrap_pyfunction!(trie_root, m)?)?;
    m.add_function(wrap_pyfunction!(trie_prove, m)?)?;
    m.add_function(wrap_pyfunction!(trie_verify, m)?)?;
    m.add_function(wrap_pyfunction!(trie_prefix_verify, m)?)?;
    m.add_function(wrap_pyfunction!(trie_range_verify, m)?)?;
    m.add_function(wrap_pyfunction!(trie_check, m)?)?;
    m.add_function(wrap_pyfunction!(trie_verify_proof, m)?)?;
    m.add_function(wrap_pyfunction!(poseidon_hash, m)?)?;
    m.add_function(wrap_pyfunction!(poseidon_compress, m)?)?;
    m.add_function(wrap_pyfunction!(fr_from_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(fr_to_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(poseidon_merkle_root, m)?)?;
    m.add_function(wrap_pyfunction!(poseidon_verify_inclusion, m)?)?;
    m.add_function(wrap_pyfunction!(poseidon_verify_absence, m)?)?;
    m.add_function(wrap_pyfunction!(poseidon_zero_hashes, m)?)?;
    m.add_function(wrap_pyfunction!(poseidon_tree_root, m)?)?;
    m.add_function(wrap_pyfunction!(bn254_add, m)?)?;
    m.add_function(wrap_pyfunction!(bn254_mul, m)?)?;
    m.add_function(wrap_pyfunction!(bn254_pairing, m)?)?;
    m.add_function(wrap_pyfunction!(groth16_verify, m)?)?;
    m.add_function(wrap_pyfunction!(sp1_verify, m)?)?;
    m.add_function(wrap_pyfunction!(sp1_hash_public_values, m)?)?;
    m.add("PROOFS_MAX_PROOF_WEIGHT", dilf4s_proofs::MAX_PROOF_WEIGHT)?;
    m.add("POSEIDON_MAX_INPUTS", poseidon::MAX_INPUTS)?;
    m.add("POSEIDON_MAX_DEPTH", dilf4s_proofs::poseidon::merkle::MAX_DEPTH)?;
    // r is one more than the largest element, -1
    let largest = poseidon::fr_to_int(Fr::from(-1i64));
    m.add("POSEIDON_FR_MODULUS", py_int(m.py(), &largest)?.add(1)?)?;
    m.add("TRIE_MAX_FIXED_BYTES", trie::MAX_FIXED_BYTES)?;
    m.add("TRIE_MAX_VARIABLE_BYTES", trie::MAX_VARIABLE_BYTES)?;
    m.add("GROTH16_PROOF_BYTES", groth16::PROOF_BYTES)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::panic, reason = "unit tests fail with diagnostics")]
mod tests {
    use core::cell::Cell;

    use dilf4s_core::generated::trie::{TrieLeaf, TrieRecord, TrieSegment};
    use dilf4s_core::hash::{Digest, HashAlgorithm, Hasher, Sha256, Sha512};
    use dilf4s_proofs::merkle::{self, MerkleDigestSubject};
    use dilf4s_proofs::trie::{KeyMode, TrieError, TrieHashing, TrieKeyReason, TrieProof, VerifiedProof};
    use pyo3::prelude::*;
    use pyo3::types::{PyBytes, PyList};

    use super::{Checked, CheckedTrie, Found, Keeps, merkle_digest_fits, merkle_digest_list};
    use crate::boundary::at;

    std::thread_local! {
        /// The hashes this thread's [`Counted`] has finished.
        static FINISHED: Cell<u64> = const { Cell::new(0) };
    }

    /// SHA-256 that counts the hashes it finishes, so a test can tell whether an answer hashed anything.
    #[derive(Clone, Copy, Debug)]
    enum Counted {}

    impl Hasher for Counted {
        const ALGORITHM: HashAlgorithm = Sha256::ALGORITHM;
        const OUTPUT_SIZE: usize = Sha256::OUTPUT_SIZE;
        type Output = <Sha256 as Hasher>::Output;
        type State = <Sha256 as Hasher>::State;

        fn start() -> Self::State {
            Sha256::start()
        }

        fn absorb(state: &mut Self::State, data: &[u8]) {
            Sha256::absorb(state, data);
        }

        fn finish(state: Self::State) -> Self::Output {
            FINISHED.set(FINISHED.get().saturating_add(1));
            Sha256::finish(state)
        }

        fn output_from_slice(bytes: &[u8]) -> Option<Self::Output> {
            Sha256::output_from_slice(bytes)
        }
    }

    keeps! { KeptCounted, VerifiedCounted, Counted; }

    /// What a checked trie says, in a form tests compare whole.
    #[derive(Debug, PartialEq, Eq)]
    enum Said {
        Present(alloc::vec::Vec<u8>),
        Absent,
        NotCovered,
    }

    fn said(found: Result<Found, TrieError>) -> Result<Said, TrieError> {
        found.map(|f| match f {
            Found::Present(h) => Said::Present(h),
            Found::Absent => Said::Absent,
            Found::NotCovered => Said::NotCovered,
        })
    }

    #[test]
    fn a_checked_trie_proof_hashes_once_and_answers_without_hashing() {
        let key = [0xa5u8];
        let value = alloc::vec![7u8; 32];
        let leaf = TrieRecord::TrieLeaf(TrieLeaf { s: TrieSegment { n: 8, b: key.to_vec() }, v: value.clone() });
        let proof = || TrieProof::<Counted>::from_records(core::slice::from_ref(&leaf));
        let hashing = TrieHashing::<Counted>::new();
        let mode = KeyMode::fixed(1).unwrap_or_else(|e| panic!("mode: {e:?}"));
        let root =
            proof().and_then(|p| p.compute_root(&hashing, mode)).unwrap_or_else(|e| panic!("the proof's root: {e:?}"));

        // one check hashes the proof's nodes: the same count as the reference check, and more than none
        let before = FINISHED.get();
        let reference = proof().unwrap_or_else(|e| panic!("proof: {e:?}"));
        reference.check(&hashing, mode, &root).map_or_else(|e| panic!("check: {e:?}"), drop);
        let one_check = FINISHED.get().saturating_sub(before);
        assert!(one_check > 0, "a check hashes the proof");

        let before = FINISHED.get();
        let checked = proof()
            .and_then(|p| Checked::<Counted>::new(p, &hashing, mode, &root))
            .unwrap_or_else(|e| panic!("checked: {e:?}"));
        assert_eq!(FINISHED.get().saturating_sub(before), one_check, "keeping a proof checks it exactly once");

        let after = FINISHED.get();
        let entry = alloc::vec![(key.to_vec(), value.clone())];
        for _ in 0..3 {
            assert_eq!(said(checked.lookup(&key)), Ok(Said::Present(value.clone())));
            assert_eq!(said(checked.lookup(&[0x00])), Ok(Said::Absent));
            let long = said(checked.lookup(&[0xa5, 0x00])).err();
            assert_eq!(long, mode.path(&[0xa5, 0x00]).err(), "a key the mode refuses");
            assert_eq!(
                long,
                Some(TrieError::InvalidKey { reason: TrieKeyReason::FixedLength { bytes: 1, actual: 2 } }),
                "a key the mode refuses"
            );
            assert_eq!(checked.prefix(&[]), Ok(Some(entry.clone())));
            assert_eq!(checked.prefix(&[0x00]), Ok(Some(alloc::vec![])));
            assert_eq!(checked.range(&[0x00], None), Ok(Some(entry.clone())));
            assert_eq!(checked.range(&[0x00], Some(&[0xa5])), Ok(Some(alloc::vec![])));
            assert_eq!(checked.encode(), reference.to_value());
        }
        assert_eq!(FINISHED.get(), after, "no answer hashes the proof again");

        // another root is still refused by the check, as before
        let other = Digest::<Counted>::from_slice(&[0u8; 32]).unwrap_or_else(|e| panic!("digest: {e:?}"));
        let refused = proof().and_then(|p| Checked::<Counted>::new(p, &hashing, mode, &other)).map(drop);
        assert_eq!(refused, reference.check(&hashing, mode, &other).map(drop));
        assert!(matches!(refused, Err(TrieError::RootMismatch { .. })));
    }

    #[test]
    fn a_measured_merkle_digest_is_refused_as_its_bytes_are() {
        for subject in [MerkleDigestSubject::LeafHashes { index: 3 }, MerkleDigestSubject::Path { index: 0 }] {
            for n in [0, 1, 31, 32, 33, 64, 1 << 20] {
                let bytes = alloc::vec![0; n];
                assert_eq!(
                    merkle_digest_fits::<Sha256>(n, subject.clone()),
                    merkle::digest_of::<Sha256>(&bytes, subject.clone()).map(drop),
                    "SHA-256, {n} bytes"
                );
                assert_eq!(
                    merkle_digest_fits::<Sha512>(n, subject.clone()),
                    merkle::digest_of::<Sha512>(&bytes, subject.clone()).map(drop),
                    "SHA-512, {n} bytes"
                );
            }
        }
    }

    #[test]
    fn a_merkle_digest_list_of_the_width_is_copied_whole() {
        Python::initialize();
        Python::attach(|py| {
            let digests = [PyBytes::new(py, &[7; 32]), PyBytes::new(py, &[8; 32]), PyBytes::new(py, &[9; 32])];
            let list = PyList::new(py, digests).unwrap_or_else(|e| panic!("list: {e}"));
            let kept = merkle_digest_list::<Sha256>(list.as_any(), at(0), |index| MerkleDigestSubject::Path { index })
                .unwrap_or_else(|_| panic!("digests of the width are kept"));
            assert_eq!(kept, alloc::vec![alloc::vec![7; 32], alloc::vec![8; 32], alloc::vec![9; 32]]);
        });
    }
}
