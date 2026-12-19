//! `dilf4s.signing` (dilf4s-signing): verification for every scheme, signing and key derivation, VRFs, key-evolving
//! signatures and sigma proofs.
//!
//! A scheme, suite or construction is named as `signing.md` and the vectors name it; a name outside the closed set is
//! an argument outside its static type (a `Literal`), so a `TypeMismatch`. Secret keys are frozen classes whose
//! `repr` never shows their bytes; their Rust values are zeroized when the last reference drops. `to_bytes` hands
//! Python a copy, which Python cannot zeroize.

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use dilf4s_core::error::HostType;
use dilf4s_signing::error::SigmaPropositionReason;
use dilf4s_signing::kes::{CardanoKey, CardanoSumKes, KesProduct, KesRefusal, KesSum, ProductKey, SumKey};
use dilf4s_signing::keys::path::{ChildIndex, HARDENED_OFFSET};
use dilf4s_signing::keys::unicode15::assigned_text;
use dilf4s_signing::keys::{ExtendedKey, bip32, bip39, icarus, path, slip10};
use dilf4s_signing::scheme::{BlsPop, Encoding, Scheme as _};
use dilf4s_signing::sigma::{self, Proposition};
use dilf4s_signing::vrf::{self, SuiteId};
use dilf4s_signing::{
    CryptoEncodingReason, CryptoError, CryptoKeyReason, CryptoSubject, DerivationReason, KesError, KeyError,
    MnemonicReason, PassphraseReason, SchemeId, SigmaError, SigningScheme, VrfError, WordListReason, bls, ecdsa,
    ecrecover, ed25519, ed25519_bip32, ristretto255, schnorr,
};
use pyo3::buffer::{Element, PyBuffer, PyUntypedBuffer};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::pyclass::CompareOp;
use pyo3::types::{PyByteArray, PyBytes, PyList, PyMemoryView, PySlice, PyString, PyTuple};
use unicode_normalization::UnicodeNormalization as _;
use zeroize::Zeroizing;

use crate::boundary::{
    Answer, At, Fail, Held, Reads, at, bytes, bytes_len, call, count, i64_arg, is_int, items, name, py_bool, py_bytes,
    py_none, py_str, py_tuple, py_u64, receiver, text, text_kind, tuple_of, u32_arg, usize_arg, value,
};
use crate::core_api::AlgorithmName;
use crate::errors::Refusal;
use crate::value::PyValue;

fn crypto<'py>(py: Python<'py>) -> impl Fn(CryptoError) -> Fail<'py> {
    move |e| e.refuse(py)
}

fn key_error<'py>(py: Python<'py>) -> impl Fn(KeyError) -> Fail<'py> {
    move |e| e.refuse(py)
}

// ------------------------------------------------------------------------------------------------ verification

const SIGNERS: [&str; 8] = [
    "Ed25519",
    "Ed25519-BIP32",
    "P-256-ECDSA",
    "secp256k1-ECDSA",
    "BIP-340",
    "secp256k1-tagged-Schnorr",
    "ristretto255-Schnorr",
    "BLS12-381-PoP",
];

/// A signature scheme's name (`signing.SCHEMES`): any other text, or anything else, is a `TypeMismatch`.
fn scheme<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<SchemeId, Fail<'py>> {
    let refused = || place.refused(HostType::SignatureScheme);
    SchemeId::from_name(&name(obj, HostType::SignatureScheme, place)?).ok_or_else(refused)
}

/// Bytes-level verification: the key's, the message's and the signature's widths, then the key, then the signature
/// (`signing.md` section 1). Malformed input is a `CryptoError`; a well-formed signature that does not verify is
/// `False`.
#[pyfunction]
fn signing_verify(
    scheme_name: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    signature: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        let id = scheme(scheme_name, at(0))?;
        // every argument's type, then every width, before a buffer is copied: a malformed call copies nothing
        let lengths = (bytes_len(key, at(1))?, bytes_len(message, at(2))?, bytes_len(signature, at(3))?);
        id.measure(lengths.0, lengths.1, lengths.2).map_err(crypto(py))?;
        // one buffer passed as more than one argument is copied once
        let mut reads = Reads::default();
        let (k, m, s) = (reads.read(key, at(1))?, reads.read(message, at(2))?, reads.read(signature, at(3))?);
        let (k, m, s) = (reads.get(&k), reads.get(&m), reads.get(&s));
        let verdict =
            if id == SchemeId::BlsPop { py.detach(|| id.verify_bytes(k, m, s)) } else { id.verify_bytes(k, m, s) };
        Ok(py_bool(py, verdict.map_err(crypto(py))?))
    })
}

/// Decodes a scheme's verifying key, giving its canonical bytes: a wrong length is `InvalidEncoding`, bytes that are
/// no key `InvalidKey`.
#[pyfunction]
fn signing_decode_verifying_key(scheme_name: &Bound<'_, PyAny>, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        let id = scheme(scheme_name, at(0))?;
        let k = bytes(key, at(1))?;
        let e = crypto(py);
        let out: Vec<u8> = match id {
            SchemeId::Ed25519 | SchemeId::Ed25519Strict | SchemeId::Ed25519Libsodium => {
                ed25519::VerifyingKey::from_bytes(&k).map_err(e)?.as_bytes().to_vec()
            }
            SchemeId::P256Ecdsa => ecdsa::p256::VerifyingKey::from_bytes(&k).map_err(e)?.as_bytes().to_vec(),
            SchemeId::Secp256k1Ecdsa => ecdsa::secp256k1::VerifyingKey::from_bytes(&k).map_err(e)?.as_bytes().to_vec(),
            SchemeId::Bip340 => schnorr::bip340::VerifyingKey::from_bytes(&k).map_err(e)?.as_bytes().to_vec(),
            SchemeId::TaggedSchnorr => schnorr::tagged::VerifyingKey::from_bytes(&k).map_err(e)?.as_bytes().to_vec(),
            SchemeId::Ristretto255Schnorr => ristretto255::VerifyingKey::from_bytes(&k).map_err(e)?.as_bytes().to_vec(),
            SchemeId::BlsPop => bls::VerifyingKey::from_bytes(&k).map_err(e)?.as_bytes().to_vec(),
        };
        Ok(py_bytes(py, &out))
    })
}

/// Each distinct object of a collection decoded once (by identity, while the collection holds it): the values, and each
/// reference's position among them. Many references to one key or signature then cost one decoding, and the argument
/// Rust takes is built from the positions only once every check before it has passed.
struct Decoded<T> {
    values: Vec<T>,
    at: BTreeMap<usize, usize>,
}

impl<T: Copy> Decoded<T> {
    const fn new() -> Self {
        Self { values: Vec::new(), at: BTreeMap::new() }
    }

    /// The position of `obj`'s value, decoding it the first time it is met.
    fn index<'py>(
        &mut self,
        obj: &Bound<'py, PyAny>,
        decode: impl FnOnce(&Bound<'py, PyAny>) -> Result<T, Fail<'py>>,
    ) -> Result<usize, Fail<'py>> {
        let key = obj.as_ptr().addr();
        if let Some(&i) = self.at.get(&key) {
            return Ok(i);
        }
        self.values.push(decode(obj)?);
        let i = self.values.len().saturating_sub(1);
        self.at.insert(key, i);
        Ok(i)
    }

    /// The values at `positions`, in their order.
    fn all(&self, positions: &[usize]) -> Vec<T> {
        positions.iter().filter_map(|&i| self.values.get(i).copied()).collect()
    }
}

fn bls_key<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<bls::VerifyingKey, Fail<'py>> {
    bls::VerifyingKey::from_bytes(&bytes(obj, place)?).map_err(crypto(obj.py()))
}

/// A bytes argument whose type is checked and whose length is measured, nothing of it read or copied.
struct Measured<'py> {
    obj: Bound<'py, PyAny>,
    length: usize,
}

/// `obj` checked to be bytes (refused as [`bytes`] refuses) and measured.
fn measured<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<Measured<'py>, Fail<'py>> {
    Ok(Measured { obj: obj.clone(), length: bytes_len(obj, place)? })
}

/// A BLS verifying key's encoding, and a signature's (or a proof of possession's).
const BLS_KEY: Encoding = BlsPop::VERIFYING_KEY;
const BLS_SIGNATURE: Encoding = BlsPop::SIGNATURE;

/// The keys' and signatures' widths, in argument order: the first of another width is refused before any point is
/// decoded (`signing.md` section 1), so a call refused for a width decodes no point and copies no buffer.
fn bls_widths(py: Python<'_>, widths: impl IntoIterator<Item = (Encoding, usize)>) -> Result<(), Fail<'_>> {
    widths.into_iter().try_for_each(|(encoding, length)| encoding.measure(length)).map_err(crypto(py))
}

fn bls_signature<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<bls::Signature, Fail<'py>> {
    bls::Signature::from_bytes(&bytes(obj, place)?).map_err(crypto(obj.py()))
}

/// The BLS aggregate of signatures (a list or tuple of bytes).
#[pyfunction]
fn bls_aggregate(signatures: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = signatures.py();
    call(py, || {
        // every element's type before any is decoded (`conformance.md` section 5), then each signature in order
        let listed = items(signatures, at(0))?;
        listed.iter().enumerate().try_for_each(|(i, s)| bytes_len(s, at(0).element(i)).map(|_| ()))?;
        let mut decoded = Decoded::new();
        let positions = listed
            .iter()
            .enumerate()
            .map(|(i, s)| decoded.index(s, |s| bls_signature(s, at(0).element(i))))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(py_bytes(py, bls::aggregate(&decoded.all(&positions)).map_err(crypto(py))?.as_bytes()))
    })
}

/// `FastAggregateVerify`: every key signed the one message.
#[pyfunction]
fn bls_fast_aggregate_verify(
    keys: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    signature: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = keys.py();
    call(py, || {
        // every argument's type, then every key's width and the signature's, then each key's point, then the
        // signature's rules (`signing.md` section 1)
        let ks = items(keys, at(0))?
            .iter()
            .enumerate()
            .map(|(i, k)| measured(k, at(0).element(i)))
            .collect::<Result<Vec<_>, _>>()?;
        bytes_len(message, at(1))?;
        let s = measured(signature, at(2))?;
        bls_widths(py, ks.iter().map(|k| (BLS_KEY, k.length)).chain([(BLS_SIGNATURE, s.length)]))?;
        let mut decoded = Decoded::new();
        let positions = ks
            .iter()
            .enumerate()
            .map(|(i, k)| decoded.index(&k.obj, |k| bls_key(k, at(0).element(i))))
            .collect::<Result<Vec<_>, _>>()?;
        let s = bls_signature(&s.obj, at(2))?;
        let m = bytes(message, at(1))?;
        // the keys' vector is built only now that the signature decodes
        let ks = decoded.all(&positions);
        Ok(py_bool(py, py.detach(|| bls::fast_aggregate_verify(&ks, &m, &s))))
    })
}

/// `AggregateVerify`: each `(key, message)` pair signed, the signatures aggregated.
#[pyfunction]
fn bls_aggregate_verify(pairs: &Bound<'_, PyAny>, signature: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = pairs.py();
    call(py, || {
        // every argument's type, in order (a pair refused by its place among the pairs: one that is not a list or tuple
        // of two, `array`, or an item not bytes); every key's width and the signature's; each key's point (each
        // distinct one once); the signature's rules; and only then the messages read, once each (a shared buffer once
        // in all), as nothing after this can refuse (`signing.md` section 1)
        let read = items(pairs, at(0))?;
        let mut checked: Vec<(Measured<'_>, Bound<'_, PyAny>)> = Vec::with_capacity(read.len());
        for (i, p) in read.iter().enumerate() {
            let pair = at(0).element(i);
            let [k, m] = tuple_of::<2>(p, HostType::Array, pair)?;
            let key = measured(&k, pair)?;
            bytes_len(&m, pair)?;
            checked.push((key, m));
        }
        let s = measured(signature, at(1))?;
        bls_widths(py, checked.iter().map(|(k, _)| (BLS_KEY, k.length)).chain([(BLS_SIGNATURE, s.length)]))?;
        let mut keys = Decoded::new();
        let positions = checked
            .iter()
            .enumerate()
            .map(|(i, (k, _))| keys.index(&k.obj, |k| bls_key(k, at(0).element(i))))
            .collect::<Result<Vec<_>, _>>()?;
        let s = bls_signature(&s.obj, at(1))?;
        let mut reads = Reads::default();
        let held = checked
            .iter()
            .zip(&positions)
            .map(|((_, m), &k)| Ok((k, reads.read(m, at(0))?)))
            .collect::<Result<Vec<_>, Fail<'_>>>()?;
        let borrowed: Vec<(bls::VerifyingKey, &[u8])> =
            held.iter().filter_map(|(k, m)| keys.values.get(*k).map(|k| (*k, reads.get(m)))).collect();
        Ok(py_bool(py, py.detach(|| bls::aggregate_verify(&borrowed, &s))))
    })
}

/// Batch verification of `(key, message, signature)` triples: true only when every one verifies.
#[pyfunction]
fn bls_batch_verify(triples: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = triples.py();
    call(py, || {
        // a triple's type refused as `bls_aggregate_verify` refuses a pair's; then every key's and signature's width,
        // triple by triple; then every key's point; then every signature's rules (`signing.md` section 1)
        let read = items(triples, at(0))?;
        let mut checked: Vec<(Measured<'_>, Bound<'_, PyAny>, Measured<'_>)> = Vec::with_capacity(read.len());
        for (i, t) in read.iter().enumerate() {
            let triple = at(0).element(i);
            let [k, m, s] = tuple_of::<3>(t, HostType::Array, triple)?;
            let key = measured(&k, triple)?;
            bytes_len(&m, triple)?;
            checked.push((key, m, measured(&s, triple)?));
        }
        bls_widths(py, checked.iter().flat_map(|(k, _, s)| [(BLS_KEY, k.length), (BLS_SIGNATURE, s.length)]))?;
        let (mut keys, mut sigs) = (Decoded::new(), Decoded::new());
        let key_positions = checked
            .iter()
            .enumerate()
            .map(|(i, (k, _, _))| keys.index(&k.obj, |k| bls_key(k, at(0).element(i))))
            .collect::<Result<Vec<_>, _>>()?;
        let sig_positions = checked
            .iter()
            .enumerate()
            .map(|(i, (_, _, s))| sigs.index(&s.obj, |s| bls_signature(s, at(0).element(i))))
            .collect::<Result<Vec<_>, _>>()?;
        // every check made, the messages are read once each (a shared buffer once in all), each distinct key and
        // signature having been decoded once
        let mut reads = Reads::default();
        let held = checked
            .iter()
            .zip(key_positions.iter().zip(&sig_positions))
            .map(|((_, m, _), (&k, &s))| Ok((k, reads.read(m, at(0))?, s)))
            .collect::<Result<Vec<_>, Fail<'_>>>()?;
        let borrowed: Vec<(bls::VerifyingKey, &[u8], bls::Signature)> = held
            .iter()
            .filter_map(|(k, m, s)| Some((*keys.values.get(*k)?, reads.get(m), *sigs.values.get(*s)?)))
            .collect();
        Ok(py_bool(py, py.detach(|| bls::batch_verify(&borrowed))))
    })
}

/// `PopVerify`: the key's proof of possession.
#[pyfunction]
fn bls_pop_verify(key: &Bound<'_, PyAny>, proof: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        // both types, then both widths, then the key's point, then the proof's rules (`signing.md` section 1)
        let (k, p) = (measured(key, at(0))?, measured(proof, at(1))?);
        bls_widths(py, [(BLS_KEY, k.length), (BLS_SIGNATURE, p.length)])?;
        let k = bls_key(&k.obj, at(0))?;
        let p = bls_signature(&p.obj, at(1))?;
        Ok(py_bool(py, py.detach(|| bls::pop_verify(&k, &p))))
    })
}

/// Ethereum's `ecrecover`: the 20-byte address of the key that signed a 32-byte digest (`r || s || v`, 65 bytes), or
/// `None` when no key did.
#[pyfunction]
fn ecrecover_address(digest: &Bound<'_, PyAny>, signature: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = digest.py();
    call(py, || {
        // both types, then both widths, measured uncopied, before either is copied (`conformance.md` section 5)
        let (d, s) = (measured(digest, at(0))?, measured(signature, at(1))?);
        ecrecover::widths(d.length, s.length).map_err(crypto(py))?;
        let (d, s) = (bytes(&d.obj, at(0))?, bytes(&s.obj, at(1))?);
        Ok(ecrecover::recover(&d, &s).map_err(crypto(py))?.map_or_else(|| py_none(py), |a| py_bytes(py, &a)))
    })
}

/// The Ethereum address of a secp256k1 key (33 bytes compressed, `02`/`03`, or 65 uncompressed, `04`). Every other
/// form is refused as `InvalidKey`, the Rust `sec1` crate's compact form (`05`, then x) among them, as in Scala and Java.
#[pyfunction]
fn eth_address_of_key(key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        // its length, measured uncopied, before it is copied
        let k = measured(key, at(0))?;
        ecrecover::key_length(k.length).map_err(crypto(py))?;
        Ok(py_bytes(py, &ecrecover::address_of_key(&bytes(&k.obj, at(0))?).map_err(crypto(py))?))
    })
}

// ------------------------------------------------------------------------------------------------ signing keys

enum Secret {
    Ed25519(ed25519::SigningKey),
    Ed25519Bip32(ed25519_bip32::SigningKey),
    P256(ecdsa::p256::SigningKey),
    Secp256k1(ecdsa::secp256k1::SigningKey),
    Bip340(schnorr::bip340::SigningKey),
    Tagged(schnorr::tagged::SigningKey),
    Ristretto(ristretto255::SigningKey),
    Bls(bls::SigningKey),
}

/// A signing key of one scheme. Its bytes never appear in its `repr`.
#[pyclass(frozen, module = "dilf4s._native", name = "SigningKey")]
pub(crate) struct PySigningKey(Secret);

impl Secret {
    const fn scheme(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "Ed25519",
            Self::Ed25519Bip32(_) => "Ed25519-BIP32",
            Self::P256(_) => "P-256-ECDSA",
            Self::Secp256k1(_) => "secp256k1-ECDSA",
            Self::Bip340(_) => "BIP-340",
            Self::Tagged(_) => "secp256k1-tagged-Schnorr",
            Self::Ristretto(_) => "ristretto255-Schnorr",
            Self::Bls(_) => "BLS12-381-PoP",
        }
    }

    fn verifying_key(&self) -> Result<Vec<u8>, CryptoError> {
        Ok(match self {
            Self::Ed25519(k) => k.verifying_key().as_bytes().to_vec(),
            Self::Ed25519Bip32(k) => k.verifying_key().as_bytes().to_vec(),
            Self::P256(k) => k.verifying_key().as_bytes().to_vec(),
            Self::Secp256k1(k) => k.verifying_key().as_bytes().to_vec(),
            Self::Bip340(k) => k.verifying_key()?.as_bytes().to_vec(),
            Self::Tagged(k) => k.verifying_key()?.as_bytes().to_vec(),
            Self::Ristretto(k) => k.verifying_key().as_bytes().to_vec(),
            Self::Bls(k) => k.verifying_key().as_bytes().to_vec(),
        })
    }

    /// The secret key's encoding, in storage wiped when it drops (each scheme's own encoding is wiped too).
    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::Ed25519(k) => k.as_bytes().to_vec(),
            Self::Ed25519Bip32(k) => k.to_bytes().to_vec(),
            Self::P256(k) => k.to_bytes().to_vec(),
            Self::Secp256k1(k) => k.to_bytes().to_vec(),
            Self::Bip340(k) => k.as_bytes().to_vec(),
            Self::Tagged(k) => k.as_bytes().to_vec(),
            Self::Ristretto(k) => k.to_bytes().to_vec(),
            Self::Bls(k) => k.as_bytes().to_vec(),
        })
    }

    const fn randomised(&self) -> bool {
        matches!(self, Self::Bip340(_) | Self::Tagged(_) | Self::Ristretto(_))
    }
}

/// A signer's name (`signing.SIGNERS`, the argument at `place`), parsed once into the schema's closed type: any other
/// text, or anything else, is a `TypeMismatch` (`signingScheme`).
fn signer<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<SigningScheme, Fail<'py>> {
    let n = name(obj, HostType::SigningScheme, place)?;
    SigningScheme::ALL
        .into_iter()
        .find(|s| s.wire() == n.as_ref())
        .ok_or_else(|| place.refused(HostType::SigningScheme))
}

/// The key of a seed (`from_seed`) or of its encoding, for a scheme already read: the caller checks the scheme's
/// argument before the secret's, in argument order.
fn secret_of<'py>(py: Python<'py>, scheme: SigningScheme, key: &[u8], from_seed: bool) -> Result<Secret, Fail<'py>> {
    let e = crypto(py);
    Ok(match (scheme, from_seed) {
        (SigningScheme::Ed25519, true) => Secret::Ed25519(ed25519::from_seed(key).map_err(e)?.0),
        (SigningScheme::Ed25519, false) => Secret::Ed25519(ed25519::SigningKey::from_bytes(key).map_err(e)?),
        (SigningScheme::Ed25519Bip32, _) => {
            Secret::Ed25519Bip32(ed25519_bip32::SigningKey::from_bytes(key).map_err(e)?)
        }
        (SigningScheme::P256Ecdsa, true) => Secret::P256(ecdsa::p256::from_seed(key).map_err(e)?.0),
        (SigningScheme::P256Ecdsa, false) => Secret::P256(ecdsa::p256::SigningKey::from_bytes(key).map_err(e)?),
        (SigningScheme::Secp256k1Ecdsa, true) => Secret::Secp256k1(ecdsa::secp256k1::from_seed(key).map_err(e)?.0),
        (SigningScheme::Secp256k1Ecdsa, false) => {
            Secret::Secp256k1(ecdsa::secp256k1::SigningKey::from_bytes(key).map_err(e)?)
        }
        (SigningScheme::Bip340, true) => Secret::Bip340(schnorr::bip340::from_seed(key).map_err(e)?.0),
        (SigningScheme::Bip340, false) => Secret::Bip340(schnorr::bip340::SigningKey::from_bytes(key).map_err(e)?),
        (SigningScheme::Secp256k1TaggedSchnorr, true) => Secret::Tagged(schnorr::tagged::from_seed(key).map_err(e)?.0),
        (SigningScheme::Secp256k1TaggedSchnorr, false) => {
            Secret::Tagged(schnorr::tagged::SigningKey::from_bytes(key).map_err(e)?)
        }
        (SigningScheme::Ristretto255Schnorr, true) => Secret::Ristretto(ristretto255::from_seed(key).map_err(e)?.0),
        (SigningScheme::Ristretto255Schnorr, false) => {
            Secret::Ristretto(ristretto255::SigningKey::from_bytes(key).map_err(e)?)
        }
        (SigningScheme::Bls12381Pop, true) => Secret::Bls(bls::from_seed(key).map_err(e)?.0),
        (SigningScheme::Bls12381Pop, false) => Secret::Bls(bls::SigningKey::from_bytes(key).map_err(e)?),
    })
}

fn py_signing_key(py: Python<'_>, s: Secret) -> PyResult<Bound<'_, PyAny>> {
    Bound::new(py, PySigningKey(s)).map(Bound::into_any)
}

/// A randomised scheme's 32 bytes of randomness, refused as the scheme refuses another length: BIP-340's auxiliary
/// randomness, or ristretto255's nonce randomness.
fn randomness_of(secret: &Secret, r: &[u8]) -> Result<[u8; 32], CryptoError> {
    let subject = randomness_subject(secret);
    <[u8; 32]>::try_from(r).map_err(|_| CryptoError::InvalidEncoding {
        subject,
        reason: CryptoEncodingReason::Width { expected: 32, actual: u64::try_from(r.len()).unwrap_or(u64::MAX) },
    })
}

/// A 32-byte argument's width, refused as the scheme refuses it before the argument is read.
fn width(subject: CryptoSubject, actual: usize) -> Result<(), CryptoError> {
    if actual == 32 {
        return Ok(());
    }
    let reason = CryptoEncodingReason::Width { expected: 32, actual: u64::try_from(actual).unwrap_or(u64::MAX) };
    Err(CryptoError::InvalidEncoding { subject, reason })
}

/// What a scheme's randomness is read as: ristretto255's nonce randomness, the BIP-340 schemes' auxiliary randomness.
fn randomness_subject(secret: &Secret) -> CryptoSubject {
    match secret {
        Secret::Ristretto(_) => CryptoSubject::NonceRandomness,
        Secret::Bip340(_)
        | Secret::Tagged(_)
        | Secret::Ed25519(_)
        | Secret::Ed25519Bip32(_)
        | Secret::P256(_)
        | Secret::Secp256k1(_)
        | Secret::Bls(_) => CryptoSubject::Bip340AuxiliaryRandomness,
    }
}

/// A BIP-340 message: exactly 32 bytes, refused as the scheme's message decoding refuses it.
fn bip340_message(m: &[u8]) -> Result<[u8; 32], CryptoError> {
    <[u8; 32]>::try_from(m).map_err(|_| CryptoError::InvalidEncoding {
        subject: CryptoSubject::Bip340Message,
        reason: CryptoEncodingReason::Width { expected: 32, actual: u64::try_from(m.len()).unwrap_or(u64::MAX) },
    })
}

#[pymethods]
impl PySigningKey {
    /// The key a scheme derives from a seed (`signing.md` section 1.7): Ed25519's and the Schnorr schemes' 32-byte
    /// seed, ECDSA's scalar, BLS's `KeyGen`. The scheme is checked first, then the seed; a seed given as a mutable
    /// buffer is copied into storage wiped when the call ends.
    #[staticmethod]
    fn from_seed(scheme_name: &Bound<'_, PyAny>, seed: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = seed.py();
        call(py, || {
            let scheme = signer(scheme_name, at(0))?;
            let s = SecretArg::read(seed, at(1))?;
            Ok(py_signing_key(py, secret_of(py, scheme, &s, true)?)?)
        })
    }

    /// The key of its encoding: a wrong length is `InvalidEncoding`, an out-of-range scalar (or an unclamped Ed25519-BIP32
    /// `kL`) `InvalidKey`. The scheme is checked first, then the key, read as [`Self::from_seed`] reads its seed.
    #[staticmethod]
    fn from_bytes(scheme_name: &Bound<'_, PyAny>, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            let scheme = signer(scheme_name, at(0))?;
            let k = SecretArg::read(key, at(1))?;
            Ok(py_signing_key(py, secret_of(py, scheme, &k, false)?)?)
        })
    }

    /// BLS `derive_master_SK` (EIP-2333) of a seed of at least 32 bytes, read as [`Self::from_seed`] reads its seed.
    #[staticmethod]
    fn bls_derive_master(seed: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = seed.py();
        call(py, || {
            let s = SecretArg::read(seed, at(0))?;
            Ok(py_signing_key(py, Secret::Bls(bls::derive_master_sk(&s).map_err(crypto(py))?))?)
        })
    }

    /// The scheme.
    #[getter]
    fn scheme(&self) -> &'static str {
        self.0.scheme()
    }

    /// The verifying key's canonical bytes.
    fn verifying_key(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || Ok(py_bytes(py, &self.0.verifying_key().map_err(crypto(py))?)))
    }

    /// The secret key's bytes: a copy Python holds, which it cannot zeroize (the binding's own copy is wiped).
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        py_bytes(py, &self.0.to_bytes())
    }

    /// A signature on `message`. BIP-340, tagged Schnorr and ristretto255 take 32 bytes of `randomness` (the
    /// auxiliary randomness or nonce seed); the others are deterministic and take none. A BIP-340 message is 32 bytes.
    ///
    /// For ristretto255 the `randomness` should be fresh for every signature (for example `secrets.token_bytes(32)`
    /// on each call). Its nonce is hedged: derived from the randomness, the signing key and the message
    /// (docs/specs/signing.md section 1.5), so the same randomness used by one key for two different messages no
    /// longer forces a repeated nonce and does not reveal that key. Fresh randomness can still mitigate some fault and
    /// side-channel attacks.
    #[pyo3(signature = (message, randomness = None))]
    fn sign(&self, message: &Bound<'_, PyAny>, randomness: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        let py = message.py();
        call(py, || {
            // each argument's host type, then the fixed widths in argument order (BIP-340's message, then the
            // randomness), measured without copying; bytes of another width are the scheme's typed refusal, as every
            // SDK gives it
            let message_len = bytes_len(message, at(0))?;
            let given = match (self.0.randomised(), randomness.filter(|r| !r.is_none())) {
                (true, Some(r)) => {
                    Some((r, bytes_len(r, at(1)).map_err(|f| f.refused_as(at(1), HostType::Randomness))?))
                }
                (true, None) => return Err(at(1).refused(HostType::Randomness)),
                (false, Some(_)) => return Err(at(1).refused(HostType::NoRandomness)),
                (false, None) => None,
            };
            if matches!(self.0, Secret::Bip340(_)) {
                width(CryptoSubject::Bip340Message, message_len).map_err(crypto(py))?;
            }
            if let Some((_, n)) = given {
                width(randomness_subject(&self.0), n).map_err(crypto(py))?;
            }
            let m = bytes(message, at(0))?;
            // the randomness, as secret as the nonce it seeds: a mutable buffer's copy, and the 32 bytes, are wiped
            let a: Zeroizing<[u8; 32]> = Zeroizing::new(match given {
                Some((r, _)) => {
                    let r = SecretArg::read(r, at(1)).map_err(|f| f.refused_as(at(1), HostType::Randomness))?;
                    randomness_of(&self.0, &r).map_err(crypto(py))?
                }
                None => [0; 32],
            });
            let e = crypto(py);
            let sig: Vec<u8> = match &self.0 {
                Secret::Ed25519(k) => k.sign(&m).map_err(e)?.as_bytes().to_vec(),
                Secret::Ed25519Bip32(k) => k.sign(&m).map_err(e)?.as_bytes().to_vec(),
                Secret::P256(k) => k.sign(&m).map_err(e)?.as_bytes().to_vec(),
                Secret::Secp256k1(k) => k.sign(&m).map_err(e)?.as_bytes().to_vec(),
                Secret::Bip340(k) => k.sign(&bip340_message(&m).map_err(&e)?, &a).map_err(e)?.as_bytes().to_vec(),
                Secret::Tagged(k) => k.sign(&m, &a).map_err(e)?.as_bytes().to_vec(),
                Secret::Ristretto(k) => k.sign(&m, &a).map_err(e)?.as_bytes().to_vec(),
                Secret::Bls(k) => py.detach(|| k.sign(&m)).as_bytes().to_vec(),
            };
            Ok(py_bytes(py, &sig))
        })
    }

    /// A BLS key's proof of possession; another scheme's key has none (`TypeMismatch` of the receiver).
    fn pop_prove(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || match &self.0 {
            Secret::Bls(k) => Ok(py_bytes(py, py.detach(|| k.pop_prove()).as_bytes())),
            _ => Err(receiver(HostType::BlsSigningKey)),
        })
    }

    /// A BLS key's EIP-2333 child; another scheme's key has none (`TypeMismatch` of the receiver).
    fn bls_derive_child(&self, index: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = index.py();
        call(py, || {
            // the receiver, then the index's type, then its range, as TypeScript checks them
            let Secret::Bls(k) = &self.0 else {
                return Err(receiver(HostType::BlsSigningKey));
            };
            if !is_int(index) {
                return Err(at(0).refused(HostType::Integer));
            }
            // an int that is no 32-bit index is the scheme's typed refusal, as every SDK gives it
            let i = index
                .extract::<u32>()
                .map_err(|_| crypto(py)(CryptoError::InvalidKey { reason: CryptoKeyReason::Eip2333Index }))?;
            Ok(py_signing_key(py, Secret::Bls(bls::derive_child_sk(k, i).map_err(crypto(py))?))?)
        })
    }

    /// Constant-time equality of two keys of the same scheme.
    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> Py<PyAny> {
        let py = other.py();
        let same = |o: &Self| match (&self.0, &o.0) {
            (Secret::Ed25519(a), Secret::Ed25519(b)) => a == b,
            (Secret::Ed25519Bip32(a), Secret::Ed25519Bip32(b)) => a == b,
            (Secret::P256(a), Secret::P256(b)) => a == b,
            (Secret::Secp256k1(a), Secret::Secp256k1(b)) => a == b,
            (Secret::Bip340(a), Secret::Bip340(b)) => a == b,
            (Secret::Tagged(a), Secret::Tagged(b)) => a == b,
            (Secret::Ristretto(a), Secret::Ristretto(b)) => a == b,
            (Secret::Bls(a), Secret::Bls(b)) => a == b,
            _ => false,
        };
        match (other.cast::<Self>(), op) {
            (Ok(o), CompareOp::Eq) => py_bool(py, same(o.get())).unbind(),
            (Ok(o), CompareOp::Ne) => py_bool(py, !same(o.get())).unbind(),
            _ => py.NotImplemented(),
        }
    }

    fn __repr__(&self) -> String {
        alloc::format!("SigningKey({}, <redacted>)", self.0.scheme())
    }
}

// ------------------------------------------------------------------------------------------------ key derivation

/// A child index as BIP-32 serializes it: hardened from 2**31. An int outside 0 to 2**32 - 1 is no serialized index,
/// refused as the derivation refuses an index out of range (`IndexRange`); anything but an int is a `TypeMismatch`
/// (`childIndex`).
fn child_index<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<ChildIndex, Fail<'py>> {
    let py = obj.py();
    if !is_int(obj) {
        return Err(place.refused(HostType::ChildIndex));
    }
    let i = obj
        .extract::<u32>()
        .map_err(|_| KeyError::InvalidDerivation { reason: DerivationReason::IndexRange }.refuse(py))?;
    let made = match i.checked_sub(HARDENED_OFFSET) {
        Some(h) => ChildIndex::hardened(h),
        None => ChildIndex::soft(i),
    };
    made.map_err(key_error(py))
}

fn parsed_path<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<Vec<ChildIndex>, Fail<'py>> {
    let py = obj.py();
    path::parse(&name(obj, HostType::Text, place)?).map_err(|e| KeyError::from(e).refuse(py))
}

/// A derivation path (`m/44'/0'/0`, strictly: no spaces, ASCII digits, no leading zeros, at most 10 digits a segment
/// and 255 segments) as its serialized indices, hardened from 2**31.
#[pyfunction]
fn parse_path(text: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = text.py();
    call(py, || {
        let indices = parsed_path(text, at(0))?
            .into_iter()
            .map(|i| py_u64(py, u64::from(i.serialized())))
            .collect::<PyResult<Vec<_>>>()?;
        Ok(py_tuple(py, indices)?)
    })
}

/// The words a BIP-39 list holds (`WordList::new` refuses any other count before it reads a word).
const WORDS: usize = 2048;

/// A BIP-39 word list: 2048 distinct words and their separator.
#[pyclass(frozen, module = "dilf4s._native", name = "WordList")]
pub(crate) struct PyWordList(bip39::WordList);

#[pymethods]
impl PyWordList {
    /// The English list.
    #[staticmethod]
    fn english() -> Self {
        Self(bip39::WordList::english())
    }

    /// A list of 2048 distinct words (a list or tuple of str) and one separator character. Rust checks the separator
    /// and then the count before it reads any word, so a list of another count is refused by its count alone, its
    /// words neither read nor copied.
    #[staticmethod]
    #[pyo3(signature = (words, separator = None))]
    fn of(words: &Bound<'_, PyAny>, separator: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        let py = words.py();
        call(py, || {
            // each argument's host type first, in argument order (a list or tuple, its size held by the object; then
            // a str), before the separator's rule and then the count's
            let n = count(words, at(0))?;
            let sep = match separator.filter(|s| !s.is_none()) {
                None => ' ',
                Some(s) => {
                    // one code point, read by its length before its text (a str's length is its code points, held by
                    // the object); any other is refused by its length, unread, and named by no preview
                    let Ok(str) = s.cast::<PyString>() else {
                        return Err(at(1).refused(HostType::Text));
                    };
                    // the str's own code points, never a subclass's `__len__`
                    if str.code_point_len()? != 1 {
                        return Err(
                            KeyError::InvalidWordList { reason: WordListReason::Separator, separator: None }.refuse(py)
                        );
                    }
                    let t = text(s, HostType::Text, at(1))?;
                    match t.map(str::chars).and_then(|mut cs| cs.next()) {
                        Some(c) => c,
                        // a lone surrogate is one code point and no character: not a separator, and not previewed
                        None => {
                            return Err(KeyError::InvalidWordList {
                                reason: WordListReason::Separator,
                                separator: None,
                            }
                            .refuse(py));
                        }
                    }
                }
            };
            // the separator as Rust refuses it (given no words), at every count, before any word is read or copied;
            // then the count, in Rust's words and order
            match bip39::WordList::new(Vec::new(), sep) {
                Err(KeyError::InvalidWordList { separator: None, .. }) | Ok(_) => {}
                Err(e) => return Err(e.refuse(py)),
            }
            if n != WORDS {
                let actual = u64::try_from(n).unwrap_or(u64::MAX);
                return Err(
                    KeyError::InvalidWordList { reason: WordListReason::Count { actual }, separator: None }.refuse(py)
                );
            }
            let held = items(words, at(0))?;
            // Rust normalises every word (NFKD) and refuses fewer than 2048 distinct ones, naming how many it found.
            // That verdict is made here first, on borrowed text, normalising each distinct object once: a list of many
            // references to one large word is refused at the cost of that word, never of 2048 copies of it
            let mut normal: Vec<String> = Vec::new();
            let mut met: BTreeSet<usize> = BTreeSet::new();
            for (i, w) in held.iter().enumerate() {
                // a repeated object's text was read at its first position, which comes first
                if met.insert(w.as_ptr().addr()) {
                    // a word holding a code point Unicode 15.0 does not assign, a lone surrogate included, is refused
                    // before it is normalised, as Rust refuses it (signing.md section 2.1), naming its position
                    let unassigned = || {
                        let word = u64::try_from(i).unwrap_or(u64::MAX);
                        KeyError::InvalidWordList {
                            reason: WordListReason::UnassignedCodePoint { word },
                            separator: None,
                        }
                        .refuse(py)
                    };
                    let t = text(w, HostType::Text, at(0).element(i))?.ok_or_else(unassigned)?;
                    if !assigned_text(t) {
                        return Err(unassigned());
                    }
                    normal.push(t.nfkd().collect());
                }
            }
            // the distinct words among the distinct objects: every reference's word is one of them
            let distinct = normal.iter().collect::<BTreeSet<_>>().len();
            if distinct != WORDS {
                return Err(
                    KeyError::InvalidWordList { reason: WordListReason::InvalidWords, separator: None }.refuse(py)
                );
            }
            drop(normal);
            // every word was read above, so each is text without surrogates; one that were not is refused as above
            let ws = held
                .iter()
                .enumerate()
                .map(|(i, w)| {
                    let unassigned = || {
                        let word = u64::try_from(i).unwrap_or(u64::MAX);
                        KeyError::InvalidWordList {
                            reason: WordListReason::UnassignedCodePoint { word },
                            separator: None,
                        }
                        .refuse(py)
                    };
                    text(w, HostType::Text, at(0).element(i))?.map(String::from).ok_or_else(unassigned)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Bound::new(py, Self(bip39::WordList::new(ws, sep).map_err(key_error(py))?))?.into_any())
        })
    }

    /// The separator.
    #[getter]
    fn separator(&self) -> String {
        String::from(self.0.separator())
    }
}

fn word_list<'py>(obj: Option<&Bound<'py, PyAny>>, place: At) -> Result<Option<bip39::WordList>, Fail<'py>> {
    match obj.filter(|o| !o.is_none()) {
        None => Ok(None),
        Some(o) => {
            o.cast::<PyWordList>().map(|l| Some(l.get().0.clone())).map_err(|_| place.refused(HostType::WordList))
        }
    }
}

/// The BIP-39 mnemonic of 16, 20, 24, 28 or 32 bytes of entropy.
#[pyfunction]
#[pyo3(signature = (entropy, words = None))]
fn mnemonic_from_entropy(entropy: &Bound<'_, PyAny>, words: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
    let py = entropy.py();
    call(py, || {
        let e = SecretArg::read(entropy, at(0))?;
        let list = word_list(words, at(1))?.unwrap_or_else(bip39::WordList::english);
        Ok(py_str(py, &bip39::to_mnemonic(&e, &list).map_err(key_error(py))?.phrase()))
    })
}

/// A mnemonic's text, exactly as given (read by [`text`] once every argument's type is checked, `None` for one holding
/// a surrogate code point), copied into storage wiped when it drops: one holding a surrogate is no phrase of any word list
/// (whose words are Rust text), refused as `InvalidMnemonic` once every argument's type is checked, never repaired into
/// another phrase.
fn phrase<'py>(py: Python<'py>, given: Option<&str>) -> Result<Zeroizing<String>, Fail<'py>> {
    // a lone surrogate is a code point Unicode 15.0 does not assign (signing.md section 2.1)
    let refused = || KeyError::InvalidMnemonic { reason: MnemonicReason::UnassignedCodePoint }.refuse(py);
    given.map(|t| Zeroizing::new(String::from(t))).ok_or_else(refused)
}

/// The entropy a BIP-39 mnemonic encodes, its checksum checked.
#[pyfunction]
#[pyo3(signature = (mnemonic, words = None))]
fn mnemonic_to_entropy(mnemonic: &Bound<'_, PyAny>, words: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
    let py = mnemonic.py();
    call(py, || {
        // both types first; the phrase's text read only then
        text_kind(mnemonic, HostType::Text, at(0))?;
        let list = word_list(words, at(1))?.unwrap_or_else(bip39::WordList::english);
        let p = phrase(py, text(mnemonic, HostType::Text, at(0))?)?;
        let (_, entropy) = bip39::to_entropy(&p, &list).map_err(key_error(py))?;
        Ok(py_bytes(py, entropy.expose()))
    })
}

/// The BIP-39 seed of a mnemonic (checked first) and a passphrase (NFKD-normalised; one holding a code point Unicode
/// 15.0 does not assign, a lone surrogate included, is `InvalidPassphrase`).
#[pyfunction]
#[pyo3(signature = (mnemonic, passphrase = None, words = None))]
fn mnemonic_to_seed(
    mnemonic: &Bound<'_, PyAny>,
    passphrase: Option<&Bound<'_, PyAny>>,
    words: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let py = mnemonic.py();
    call(py, || {
        // every argument's type first, in argument order, no text read; the phrase's text then, and the passphrase's
        // once the phrase is accepted, as in every SDK: a lone surrogate is a code point Unicode 15.0 does not assign,
        // so InvalidMnemonic, then InvalidPassphrase
        text_kind(mnemonic, HostType::Text, at(0))?;
        let passphrase = passphrase.filter(|o| !o.is_none());
        passphrase.map(|o| text_kind(o, HostType::Text, at(1))).transpose()?;
        let list = word_list(words, at(2))?.unwrap_or_else(bip39::WordList::english);
        let p = phrase(py, text(mnemonic, HostType::Text, at(0))?)?;
        let (m, _) = bip39::to_entropy(&p, &list).map_err(key_error(py))?;
        let pass = match passphrase.map(|o| text(o, HostType::Text, at(1))).transpose()? {
            None => Zeroizing::new(String::new()),
            Some(Some(t)) => Zeroizing::new(String::from(t)),
            Some(None) => {
                return Err(KeyError::InvalidPassphrase { reason: PassphraseReason::UnassignedCodePoint }.refuse(py));
            }
        };
        let seed = py.detach(|| bip39::seed(&m, &pass)).map_err(key_error(py))?;
        Ok(py_bytes(py, seed.expose()))
    })
}

#[derive(Clone)]
enum Extended {
    Slip10(ExtendedKey<ed25519::SigningKey>),
    Bip32(ExtendedKey<ecdsa::secp256k1::SigningKey>),
    Icarus(ExtendedKey<ed25519_bip32::SigningKey>),
}

/// An extended private key: a signing key and its 32-byte chain code, of SLIP-10 (Ed25519), BIP-32 (secp256k1) or
/// BIP32-Ed25519 (Icarus).
#[pyclass(frozen, module = "dilf4s._native", name = "ExtendedKey")]
pub(crate) struct PyExtendedKey(Extended);

fn py_extended(py: Python<'_>, e: Extended) -> PyResult<Bound<'_, PyAny>> {
    Bound::new(py, PyExtendedKey(e)).map(Bound::into_any)
}

impl Extended {
    fn child(&self, i: ChildIndex) -> Result<Self, KeyError> {
        Ok(match self {
            Self::Slip10(k) => Self::Slip10(slip10::child(k, i)?),
            Self::Bip32(k) => Self::Bip32(bip32::child(k, i)?),
            Self::Icarus(k) => Self::Icarus(icarus::child(k, i)?),
        })
    }
}

#[pymethods]
impl PyExtendedKey {
    /// The SLIP-10 Ed25519 master key of a 16..64-byte seed.
    #[staticmethod]
    fn slip10_master(seed: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = seed.py();
        call(py, || {
            let s = SecretArg::read(seed, at(0))?;
            Ok(py_extended(py, Extended::Slip10(slip10::master(&s).map_err(key_error(py))?))?)
        })
    }

    /// The BIP-32 secp256k1 master key of a 16..64-byte seed.
    #[staticmethod]
    fn bip32_master(seed: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = seed.py();
        call(py, || {
            let s = SecretArg::read(seed, at(0))?;
            Ok(py_extended(py, Extended::Bip32(bip32::master(&s).map_err(key_error(py))?))?)
        })
    }

    /// The Icarus (BIP32-Ed25519) root key: PBKDF2-HMAC-SHA512 of the passphrase's UTF-8 and the entropy, clamped.
    #[staticmethod]
    #[pyo3(signature = (entropy, passphrase = None))]
    fn icarus_from_entropy(entropy: &Bound<'_, PyAny>, passphrase: Option<&Bound<'_, PyAny>>) -> PyResult<Py<PyAny>> {
        let py = entropy.py();
        call(py, || {
            let e = SecretArg::read(entropy, at(0))?;
            let pass = Zeroizing::new(match passphrase.filter(|o| !o.is_none()) {
                None => String::new(),
                // the passphrase is hashed as its UTF-8, which a lone surrogate has none of (signing.md section 2.4)
                Some(o) => String::from(text(o, HostType::Text, at(1))?.ok_or_else(|| {
                    KeyError::InvalidPassphrase { reason: PassphraseReason::LoneSurrogate }.refuse(py)
                })?),
            });
            let root = py.detach(|| icarus::from_entropy(&e, &pass)).map_err(key_error(py))?;
            Ok(py_extended(py, Extended::Icarus(root))?)
        })
    }

    /// The Icarus root key of 96 bytes `kL || kR || cc`, clamped.
    #[staticmethod]
    fn icarus_root(secret: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = secret.py();
        call(py, || {
            let s = SecretArg::read(secret, at(0))?;
            Ok(py_extended(py, Extended::Icarus(icarus::root(&s).map_err(key_error(py))?))?)
        })
    }

    /// The child at a serialized index (hardened from 2**31). SLIP-10 derives hardened children only.
    fn child(&self, index: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = index.py();
        call(py, || Ok(py_extended(py, self.0.child(child_index(index, at(0))?).map_err(key_error(py))?)?))
    }

    /// The key at a path (`m/...`) from this one.
    fn derive(&self, path: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = path.py();
        call(py, || {
            let p = parsed_path(path, at(0))?;
            let derived = p.iter().try_fold(self.0.clone(), |k, i| k.child(*i)).map_err(key_error(py))?;
            Ok(py_extended(py, derived)?)
        })
    }

    /// The signing key.
    #[getter]
    fn key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        py_signing_key(
            py,
            match &self.0 {
                Extended::Slip10(k) => Secret::Ed25519(k.key.clone()),
                Extended::Bip32(k) => Secret::Secp256k1(k.key.clone()),
                Extended::Icarus(k) => Secret::Ed25519Bip32(k.key.clone()),
            },
        )
    }

    /// The chain code.
    #[getter]
    fn chain_code<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        let cc = Zeroizing::new(match &self.0 {
            Extended::Slip10(k) => k.chain_code,
            Extended::Bip32(k) => k.chain_code,
            Extended::Icarus(k) => k.chain_code,
        });
        py_bytes(py, &*cc)
    }

    fn __repr__(&self) -> &'static str {
        match self.0 {
            Extended::Slip10(_) => "ExtendedKey(SLIP-10 Ed25519, <redacted>)",
            Extended::Bip32(_) => "ExtendedKey(BIP-32 secp256k1, <redacted>)",
            Extended::Icarus(_) => "ExtendedKey(BIP32-Ed25519, <redacted>)",
        }
    }
}

/// A derivation's refusal of its parent key: the scheme's refusal, nested whole.
fn derivation_crypto(py: Python<'_>, error: CryptoError) -> Fail<'_> {
    KeyError::InvalidDerivation { reason: DerivationReason::Crypto { error } }.refuse(py)
}

/// A public child's arguments: each argument's host type first (bytes, bytes, a child index: positions 0 to 2), then
/// their rules in argument order (conformance.md section 5): the parent key's width, the chain code's, the index's
/// range, then its hardening, all measured without copying. Each buffer is then read once; the key's point is decoded
/// only after all of them pass.
fn public_child_args<'a, 'py>(
    key: &'a Bound<'py, PyAny>,
    chain_code: &Bound<'py, PyAny>,
    index: &Bound<'py, PyAny>,
    scheme: SigningScheme,
    width: usize,
) -> Result<PublicChildArgs<'a>, Fail<'py>> {
    let py = key.py();
    let size = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let key_len = bytes_len(key, at(0))?;
    let chain_len = bytes_len(chain_code, at(1))?;
    if !is_int(index) {
        return Err(at(2).refused(HostType::ChildIndex));
    }
    if key_len != width {
        let reason = CryptoEncodingReason::Width { expected: size(width), actual: size(key_len) };
        return Err(derivation_crypto(
            py,
            CryptoError::InvalidEncoding { subject: CryptoSubject::VerifyingKey { scheme }, reason },
        ));
    }
    let chain_length = |actual: usize| {
        KeyError::InvalidDerivation { reason: DerivationReason::ChainCodeLength { actual: size(actual) } }.refuse(py)
    };
    if chain_len != 32 {
        return Err(chain_length(chain_len));
    }
    let i = child_index(index, at(2))?;
    if i.is_hardened() {
        return Err(KeyError::InvalidDerivation { reason: DerivationReason::PrivateKeyRequired }.refuse(py));
    }
    let c = bytes(chain_code, at(1))?;
    let cc = <[u8; 32]>::try_from(c.as_ref()).map_err(|_| chain_length(c.len()))?;
    Ok(PublicChildArgs { key: bytes(key, at(0))?, chain_code: cc, index: i })
}

/// A public child's checked arguments: the parent key's bytes (a `bytes` object's own, else the one copy), the chain
/// code and the soft index.
struct PublicChildArgs<'a> {
    key: Cow<'a, [u8]>,
    chain_code: [u8; 32],
    index: ChildIndex,
}

/// BIP-32 `CKDpub`: the child verifying key and chain code at a soft index, from a parent's (33-byte compressed key).
#[pyfunction]
fn bip32_public_child(
    key: &Bound<'_, PyAny>,
    chain_code: &Bound<'_, PyAny>,
    index: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        let args = public_child_args(key, chain_code, index, SigningScheme::Secp256k1Ecdsa, 33)?;
        let vk = ecdsa::secp256k1::VerifyingKey::from_bytes(&args.key).map_err(|e| derivation_crypto(py, e))?;
        let (child, code) = bip32::public_child(&vk, &args.chain_code, args.index).map_err(key_error(py))?;
        Ok(py_tuple(py, vec![py_bytes(py, child.as_bytes()), py_bytes(py, &code)])?)
    })
}

/// Icarus public (soft-only) derivation: the child verifying key and chain code from a parent's.
#[pyfunction]
fn icarus_public_child(
    key: &Bound<'_, PyAny>,
    chain_code: &Bound<'_, PyAny>,
    index: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        let args = public_child_args(key, chain_code, index, SigningScheme::Ed25519, 32)?;
        // its width checked, a key the decoder refuses is no point, so no canonical point encoding, as Icarus refuses
        // a non-canonical one (the reference and TypeScript decode it inside the derivation)
        let vk = ed25519::VerifyingKey::from_bytes(&args.key)
            .map_err(|_| KeyError::InvalidDerivation { reason: DerivationReason::NonCanonicalPoint }.refuse(py))?;
        let (child, code) = icarus::public_child(&vk, &args.chain_code, args.index).map_err(key_error(py))?;
        Ok(py_tuple(py, vec![py_bytes(py, child.as_bytes()), py_bytes(py, &code)])?)
    })
}

// ------------------------------------------------------------------------------------------------ VRF

/// A VRF suite's name (`signing.VRF_SUITES`): any other text, or anything else, is a `TypeMismatch`.
fn suite<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<SuiteId, Fail<'py>> {
    let refused = || place.refused(HostType::VrfSuite);
    SuiteId::from_name(&name(obj, HostType::VrfSuite, place)?).ok_or_else(refused)
}

/// VRF verification (RFC 9381 TAI and ELL2, and draft-03): the 64-byte output `beta` of a valid proof, else the typed
/// rejection.
#[pyfunction]
fn vrf_verify(
    suite_name: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
    alpha: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        let id = suite(suite_name, at(0))?;
        // every argument's type, then the widths the suite refuses first, measured before a buffer is copied: a
        // malformed call copies nothing
        let (key_len, _, proof_len) = (bytes_len(key, at(1))?, bytes_len(alpha, at(2))?, bytes_len(proof, at(3))?);
        id.measure(key_len, proof_len).map_err(|e: VrfError| e.refuse(py))?;
        // one buffer passed as more than one argument is copied once
        let mut reads = Reads::default();
        let (k, a, p) = (reads.read(key, at(1))?, reads.read(alpha, at(2))?, reads.read(proof, at(3))?);
        let (k, a, p) = (reads.get(&k), reads.get(&a), reads.get(&p));
        Ok(py_bytes(py, &id.verify_bytes(k, a, p).map_err(|e: VrfError| e.refuse(py))?))
    })
}

enum VrfSecret {
    Tai(vrf::SigningKey<vrf::Tai>),
    Ell2(vrf::SigningKey<vrf::Ell2>),
    Draft03(vrf::SigningKey<vrf::Draft03>),
}

/// A VRF secret key of one suite. Its bytes never appear in its `repr`.
#[pyclass(frozen, module = "dilf4s._native", name = "VrfSigningKey")]
pub(crate) struct PyVrfSigningKey(VrfSecret);

/// The key of a seed (`from_seed`) or of its encoding, for a suite already read: the caller checks the suite's argument
/// before the secret's, in argument order.
fn vrf_secret<'py>(py: Python<'py>, id: SuiteId, key: &[u8], from_seed: bool) -> Result<VrfSecret, Fail<'py>> {
    let e = |e: VrfError| e.refuse(py);
    Ok(match (id, from_seed) {
        (SuiteId::Tai, true) => VrfSecret::Tai(vrf::from_seed::<vrf::Tai>(key).map_err(e)?.0),
        (SuiteId::Tai, false) => VrfSecret::Tai(vrf::SigningKey::from_bytes(key).map_err(e)?),
        (SuiteId::Ell2, true) => VrfSecret::Ell2(vrf::from_seed::<vrf::Ell2>(key).map_err(e)?.0),
        (SuiteId::Ell2, false) => VrfSecret::Ell2(vrf::SigningKey::from_bytes(key).map_err(e)?),
        (SuiteId::Draft03, true) => VrfSecret::Draft03(vrf::from_seed::<vrf::Draft03>(key).map_err(e)?.0),
        (SuiteId::Draft03, false) => VrfSecret::Draft03(vrf::SigningKey::from_bytes(key).map_err(e)?),
    })
}

#[pymethods]
impl PyVrfSigningKey {
    /// The key of a 32-byte seed. The suite is checked first, then the seed; a seed given as a mutable buffer is copied
    /// into storage wiped when the call ends.
    #[staticmethod]
    fn from_seed(suite_name: &Bound<'_, PyAny>, seed: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = seed.py();
        call(py, || {
            let id = suite(suite_name, at(0))?;
            let s = SecretArg::read(seed, at(1))?;
            Ok(Bound::new(py, Self(vrf_secret(py, id, &s, true)?))?.into_any())
        })
    }

    /// The suite's secret key encoding: 32 bytes for RFC 9381, `seed || pk` (64) for draft-03. The suite is checked
    /// first, then the key, read as [`Self::from_seed`] reads its seed.
    #[staticmethod]
    fn from_bytes(suite_name: &Bound<'_, PyAny>, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            let id = suite(suite_name, at(0))?;
            let k = SecretArg::read(key, at(1))?;
            Ok(Bound::new(py, Self(vrf_secret(py, id, &k, false)?))?.into_any())
        })
    }

    /// The suite.
    #[getter]
    fn suite(&self) -> &'static str {
        match &self.0 {
            VrfSecret::Tai(_) => SuiteId::Tai.name(),
            VrfSecret::Ell2(_) => SuiteId::Ell2.name(),
            VrfSecret::Draft03(_) => SuiteId::Draft03.name(),
        }
    }

    /// The verifying key.
    fn verifying_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        match &self.0 {
            VrfSecret::Tai(k) => py_bytes(py, k.verifying_key().as_bytes()),
            VrfSecret::Ell2(k) => py_bytes(py, k.verifying_key().as_bytes()),
            VrfSecret::Draft03(k) => py_bytes(py, k.verifying_key().as_bytes()),
        }
    }

    /// The secret key's bytes: a copy Python holds, which it cannot zeroize.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        match &self.0 {
            VrfSecret::Tai(k) => py_bytes(py, &k.to_bytes()),
            VrfSecret::Ell2(k) => py_bytes(py, &k.to_bytes()),
            VrfSecret::Draft03(k) => py_bytes(py, &k.to_bytes()),
        }
    }

    /// The proof `pi` (80 bytes) and output `beta` (64 bytes) for `alpha`; a nonce of zero, whose proof would give the
    /// secret scalar away, is the VRF error's `ZeroNonce` (no input is known to reach it).
    fn prove(&self, alpha: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = alpha.py();
        call(py, || {
            let a = bytes(alpha, at(0))?;
            let e = |e: VrfError| e.refuse(py);
            let (pi, beta): (Vec<u8>, Vec<u8>) = match &self.0 {
                VrfSecret::Tai(k) => {
                    k.prove(&a).map(|(p, b)| (p.as_bytes().to_vec(), b.as_bytes().to_vec())).map_err(e)?
                }
                VrfSecret::Ell2(k) => {
                    k.prove(&a).map(|(p, b)| (p.as_bytes().to_vec(), b.as_bytes().to_vec())).map_err(e)?
                }
                VrfSecret::Draft03(k) => {
                    k.prove(&a).map(|(p, b)| (p.as_bytes().to_vec(), b.as_bytes().to_vec())).map_err(e)?
                }
            };
            Ok(py_tuple(py, vec![py_bytes(py, &pi), py_bytes(py, &beta)])?)
        })
    }

    fn __repr__(&self) -> String {
        alloc::format!("VrfSigningKey({}, <redacted>)", self.suite())
    }
}

// ------------------------------------------------------------------------------------------------ KES

#[derive(Clone)]
enum Construction {
    Sum(KesSum),
    Product(KesProduct),
    Cardano(CardanoSumKes),
}

/// A key-evolving signature scheme: the dilf4s sum or product composition over a hash, or Cardano's sum KES.
#[pyclass(frozen, module = "dilf4s._native", name = "Kes")]
pub(crate) struct PyKes(Construction);

/// A KES secret key with the construction that made it, which every operation on it takes.
enum KesSecret {
    Sum(KesSum, SumKey),
    Product(KesProduct, ProductKey),
    Cardano(CardanoSumKes, CardanoKey),
}

/// A KES secret key at one period, of the scheme that made it. Its bytes never appear in its `repr`.
#[pyclass(frozen, module = "dilf4s._native", name = "KesKey")]
pub(crate) struct PyKesKey(KesSecret);

fn kes_error<'py>(py: Python<'py>) -> impl Fn(KesError) -> Fail<'py> {
    move |e| e.refuse(py)
}

/// The refusal of a KES operation that signs with a leaf: the scheme's own, as `KesError`, or the leaf signer's (a zero
/// nonce), as the `CryptoError` it is, as TypeScript gives it.
fn kes_refusal<'py>(py: Python<'py>) -> impl Fn(KesRefusal) -> Fail<'py> {
    move |e| e.refuse(py)
}

fn py_kes_key(py: Python<'_>, key: KesSecret) -> PyResult<Bound<'_, PyAny>> {
    Bound::new(py, PyKesKey(key)).map(Bound::into_any)
}

#[pymethods]
impl PyKes {
    /// The dilf4s sum composition of `height` levels over a hash.
    #[staticmethod]
    fn sum(algorithm: &Bound<'_, PyAny>, height: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = algorithm.py();
        call(py, || {
            let (n, h) = (AlgorithmName::read(algorithm, at(0))?, u32_arg(height, at(1))?);
            let a = n.resolve()?;
            Ok(Bound::new(py, Self(Construction::Sum(KesSum::new(a, h).map_err(kes_error(py))?)))?.into_any())
        })
    }

    /// The dilf4s product composition of a super tree and a sub tree over a hash.
    #[staticmethod]
    fn product(
        algorithm: &Bound<'_, PyAny>,
        super_height: &Bound<'_, PyAny>,
        sub_height: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = algorithm.py();
        call(py, || {
            let n = AlgorithmName::read(algorithm, at(0))?;
            let (sup, sub) = (u32_arg(super_height, at(1))?, u32_arg(sub_height, at(2))?);
            let a = n.resolve()?;
            Ok(Bound::new(py, Self(Construction::Product(KesProduct::new(a, sup, sub).map_err(kes_error(py))?)))?
                .into_any())
        })
    }

    /// Cardano's sum KES (Ed25519, BLAKE2b-256) of `depth` levels.
    #[staticmethod]
    fn cardano(depth: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = depth.py();
        call(py, || {
            let d = u32_arg(depth, at(0))?;
            Ok(Bound::new(py, Self(Construction::Cardano(CardanoSumKes::new(d).map_err(kes_error(py))?)))?.into_any())
        })
    }

    /// `dilf4s-sum`, `dilf4s-product` or `cardano-sum`.
    #[getter]
    fn construction(&self) -> &'static str {
        match self.0 {
            Construction::Sum(_) => "dilf4s-sum",
            Construction::Product(_) => "dilf4s-product",
            Construction::Cardano(_) => "cardano-sum",
        }
    }

    /// How many periods a key signs for.
    #[getter]
    fn total_periods(&self) -> u64 {
        match &self.0 {
            Construction::Sum(k) => k.total_periods(),
            Construction::Product(k) => k.total_periods(),
            Construction::Cardano(k) => k.total_periods(),
        }
    }

    /// The signature length in bytes.
    #[getter]
    fn signature_length(&self) -> usize {
        match &self.0 {
            Construction::Sum(k) => k.signature_length(),
            Construction::Product(k) => k.signature_length(),
            Construction::Cardano(k) => k.signature_length(),
        }
    }

    /// Verifies a signature at `period`: malformed input or a period out of range is a `KesError`, a well-formed
    /// signature that does not verify `False`.
    fn verify(
        &self,
        key: &Bound<'_, PyAny>,
        period: &Bound<'_, PyAny>,
        message: &Bound<'_, PyAny>,
        signature: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = key.py();
        call(py, || {
            let mut reads = Reads::default();
            let k = reads.read(key, at(0))?;
            let t = i64_arg(period, at(1))?;
            let (m, s) = (reads.read(message, at(2))?, reads.read(signature, at(3))?);
            let (k, m, s) = (reads.get(&k), reads.get(&m), reads.get(&s));
            let verdict = match &self.0 {
                Construction::Sum(x) => x.verify(k, t, m, s),
                Construction::Product(x) => x.verify(k, t, m, s),
                Construction::Cardano(x) => x.verify(k, t, m, s),
            };
            Ok(py_bool(py, verdict.map_err(kes_error(py))?))
        })
    }

    /// The period-0 key of a 32-byte seed.
    fn generate(&self, seed: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = seed.py();
        call(py, || {
            let s = SecretArg::read(seed, at(0))?;
            let e = kes_error(py);
            let key = match &self.0 {
                Construction::Sum(x) => KesSecret::Sum(*x, py.detach(|| x.generate(&s)).map_err(e)?),
                // a product certifies its first sub tree: a leaf's refusal may come back
                Construction::Product(x) => {
                    KesSecret::Product(*x, py.detach(|| x.generate(&s)).map_err(kes_refusal(py))?)
                }
                Construction::Cardano(x) => KesSecret::Cardano(*x, py.detach(|| x.generate(&s)).map_err(e)?),
            };
            Ok(py_kes_key(py, key)?)
        })
    }

    /// A key's encoding loaded at `period`, every part checked.
    fn load(&self, raw: &Bound<'_, PyAny>, period: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = raw.py();
        call(py, || {
            let (r, t) = (SecretArg::read(raw, at(0))?, i64_arg(period, at(1))?);
            let e = kes_error(py);
            let key = match &self.0 {
                Construction::Sum(x) => KesSecret::Sum(*x, x.load(&r, t).map_err(e)?),
                Construction::Product(x) => KesSecret::Product(*x, x.load(&r, t).map_err(e)?),
                Construction::Cardano(x) => KesSecret::Cardano(*x, x.load(&r, t).map_err(e)?),
            };
            Ok(py_kes_key(py, key)?)
        })
    }
}

#[pymethods]
impl PyKesKey {
    /// The key's period.
    #[getter]
    fn period(&self) -> u64 {
        match &self.0 {
            KesSecret::Sum(_, k) => k.period(),
            KesSecret::Product(_, k) => k.period(),
            KesSecret::Cardano(_, k) => k.period(),
        }
    }

    /// The verifying key.
    fn verifying_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        let vk = match &self.0 {
            KesSecret::Sum(s, k) => s.verifying_key(k),
            KesSecret::Product(s, k) => s.verifying_key(k),
            KesSecret::Cardano(s, k) => s.verifying_key(k),
        };
        py_bytes(py, &vk)
    }

    /// The key's canonical encoding: a copy Python holds, which it cannot zeroize (the binding's own copy is wiped).
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyAny> {
        let raw = match &self.0 {
            KesSecret::Sum(s, k) => s.key_bytes(k),
            KesSecret::Product(s, k) => s.key_bytes(k),
            KesSecret::Cardano(_, k) => k.to_bytes(),
        };
        py_bytes(py, &raw)
    }

    /// A signature on `message` at the key's period.
    fn sign(&self, message: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = message.py();
        call(py, || {
            let m = bytes(message, at(0))?;
            let e = kes_refusal(py);
            let sig = match &self.0 {
                KesSecret::Sum(s, k) => s.sign(k, &m).map_err(e)?,
                KesSecret::Product(s, k) => s.sign(k, &m).map_err(e)?,
                KesSecret::Cardano(s, k) => s.sign(k, &m).map_err(e)?,
            };
            Ok(py_bytes(py, &sig))
        })
    }

    /// The key at the next period, or `Exhausted` at the last.
    fn evolve(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        call(py, || self.evolved(py, None))
    }

    /// The key at `target`, a period at or after this one.
    fn evolve_to(&self, target: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = target.py();
        call(py, || {
            let t = i64_arg(target, at(0))?;
            self.evolved(py, Some(t))
        })
    }

    fn __repr__(&self) -> String {
        alloc::format!("KesKey(period={}, <redacted>)", self.period())
    }
}

impl PyKesKey {
    fn evolved<'py>(&self, py: Python<'py>, target: Option<i64>) -> Answer<'py> {
        let e = kes_error(py);
        let key = match &self.0 {
            KesSecret::Sum(s, k) => {
                let next = py.detach(|| target.map_or_else(|| s.evolve(k), |t| s.evolve_to(k, t))).map_err(e)?;
                KesSecret::Sum(*s, next)
            }
            // a product certifies a sub tree as its super tree evolves: a leaf's refusal may come back
            KesSecret::Product(s, k) => {
                let next =
                    py.detach(|| target.map_or_else(|| s.evolve(k), |t| s.evolve_to(k, t))).map_err(kes_refusal(py))?;
                KesSecret::Product(*s, next)
            }
            KesSecret::Cardano(s, k) => {
                let next = py.detach(|| target.map_or_else(|| s.evolve(k), |t| s.evolve_to(k, t))).map_err(e)?;
                KesSecret::Cardano(*s, next)
            }
        };
        Ok(py_kes_key(py, key)?)
    }
}

// ------------------------------------------------------------------------------------------------ sigma

/// A sigma proposition: `dlog`, `dhtuple`, `and`, `or` and `threshold` over secp256k1, bounded (sigma.md).
#[pyclass(frozen, module = "dilf4s._native", name = "SigmaProposition")]
pub(crate) struct PyProposition(Proposition);

fn sigma_error<'py>(py: Python<'py>) -> impl Fn(SigmaError) -> Fail<'py> {
    move |e| e.refuse(py)
}

/// How many children a connective's argument (at `place`) holds, each checked a proposition where it stands and none
/// of them copied: the `TypeMismatch` of a child that is not one (by its place) still comes before Rust's checks.
fn children_count<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<usize, Fail<'py>> {
    let n = count(obj, place)?;
    let not = |c: Bound<'py, PyAny>| c.cast::<PyProposition>().is_err();
    let first = match (obj.cast::<PyTuple>(), obj.cast::<PyList>()) {
        (Ok(t), _) => t.iter().position(not),
        (_, Ok(l)) => l.iter().position(not),
        _ => None,
    };
    first.map_or(Ok(n), |i| Err(place.element(i).refused(HostType::SigmaProposition)))
}

fn propositions<'py>(obj: &Bound<'py, PyAny>, place: At) -> Result<Vec<Bound<'py, PyProposition>>, Fail<'py>> {
    items(obj, place)?
        .into_iter()
        .enumerate()
        .map(|(i, c)| c.cast_into::<PyProposition>().map_err(|_| place.element(i).refused(HostType::SigmaProposition)))
        .collect()
}

/// A connective over `children`: `threshold` is its `k` when it is one. The owned Rust constructors take their
/// children by value, and a list may hold one large proposition many times, so Rust's checks of a connective
/// (sigma.rs `close`, in its order and words: the threshold, an empty one, the width, the depth, the leaves) are made
/// first on the children's own counts, and the children are copied only for a connective that passes them, whose
/// size those checks bound. The SP1 guest compiles the sigma module, whose key a constructor over borrowed children
/// would move.
fn connective<'py>(
    children: &Bound<'py, PyAny>,
    place: At,
    threshold: Option<usize>,
    build: impl FnOnce(Vec<Proposition>) -> Result<Proposition, SigmaError>,
) -> Answer<'py> {
    let py = children.py();
    // the children's types and count first, read in place: the checks by count alone (the threshold, an empty one,
    // the width) then refuse a connective before any child is materialized, so millions of references to one
    // proposition cost no memory in proportion to them
    let n = children_count(children, place)?;
    let k = threshold.map(|k| i64::try_from(k).unwrap_or(i64::MAX));
    let bound = |b: usize| u64::try_from(b).unwrap_or(u64::MAX);
    let by_count: Option<SigmaPropositionReason> = if let Some(k) = k
        && !usize::try_from(k).is_ok_and(|k| (1..=n).contains(&k))
    {
        Some(SigmaPropositionReason::Threshold { k, children: bound(n) })
    } else if n == 0 {
        Some(SigmaPropositionReason::EmptyChildren)
    } else if n > sigma::MAX_CHILDREN {
        Some(SigmaPropositionReason::Children { max: bound(sigma::MAX_CHILDREN) })
    } else {
        None
    };
    if let Some(reason) = by_count {
        return Err(SigmaError::InvalidProposition { reason }.refuse(py));
    }
    let held = propositions(children, place)?;
    let depth = held.iter().map(|p| p.get().0.depth()).max().unwrap_or(0).saturating_add(1);
    let leaves = held.iter().fold(0usize, |l, p| l.saturating_add(p.get().0.leaves()));
    let refused = if depth > sigma::MAX_DEPTH {
        Some(SigmaPropositionReason::Depth { max: bound(sigma::MAX_DEPTH) })
    } else if leaves > sigma::MAX_LEAVES {
        Some(SigmaPropositionReason::Leaves { max: bound(sigma::MAX_LEAVES) })
    } else {
        None
    };
    if let Some(reason) = refused {
        return Err(SigmaError::InvalidProposition { reason }.refuse(py));
    }
    let owned = held.iter().map(|p| p.get().0.clone()).collect();
    Ok(py_proposition(py, build(owned).map_err(sigma_error(py))?)?)
}

fn py_proposition(py: Python<'_>, p: Proposition) -> PyResult<Bound<'_, PyAny>> {
    Bound::new(py, PyProposition(p)).map(Bound::into_any)
}

#[pymethods]
impl PyProposition {
    /// Knowledge of the discrete log of `pk` (33-byte compressed point).
    #[staticmethod]
    fn dlog(pk: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = pk.py();
        call(py, || Ok(py_proposition(py, Proposition::dlog(&bytes(pk, at(0))?).map_err(sigma_error(py))?)?))
    }

    /// A Diffie-Hellman tuple: `u = g^x` and `v = h^x` for one `x`.
    #[staticmethod]
    fn dh_tuple(
        g: &Bound<'_, PyAny>,
        h: &Bound<'_, PyAny>,
        u: &Bound<'_, PyAny>,
        v: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let py = g.py();
        call(py, || {
            let mut reads = Reads::default();
            let (g, h, u, v) =
                (reads.read(g, at(0))?, reads.read(h, at(1))?, reads.read(u, at(2))?, reads.read(v, at(3))?);
            let (g, h, u, v) = (reads.get(&g), reads.get(&h), reads.get(&u), reads.get(&v));
            Ok(py_proposition(py, Proposition::dh_tuple(g, h, u, v).map_err(sigma_error(py))?)?)
        })
    }

    /// Every child.
    #[staticmethod]
    fn and_(children: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = children.py();
        call(py, || connective(children, at(0), None, Proposition::and))
    }

    /// Any child.
    #[staticmethod]
    fn or_(children: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = children.py();
        call(py, || connective(children, at(0), None, Proposition::or))
    }

    /// At least `k` children.
    #[staticmethod]
    fn threshold(k: &Bound<'_, PyAny>, children: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = k.py();
        call(py, || {
            let n = usize_arg(k, at(0))?;
            connective(children, at(1), Some(n), |cs| Proposition::threshold(n, cs))
        })
    }

    /// The proposition a canonical form denotes (the JLVM's `sigma_verify` argument).
    #[staticmethod]
    fn from_value(form: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = form.py();
        call(py, || {
            let v = value(form, at(0))?;
            Ok(py_proposition(py, Proposition::from_value(&v).map_err(sigma_error(py))?)?)
        })
    }

    /// The length of a proof of it, in bytes.
    #[getter]
    fn proof_length(&self) -> usize {
        self.0.proof_length()
    }

    /// The nesting depth.
    #[getter]
    fn depth(&self) -> usize {
        self.0.depth()
    }

    /// The number of leaves.
    #[getter]
    fn leaves(&self) -> usize {
        self.0.leaves()
    }

    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> Py<PyAny> {
        let py = other.py();
        match (other.cast::<Self>(), op) {
            (Ok(o), CompareOp::Eq) => py_bool(py, self.0 == o.get().0).unbind(),
            (Ok(o), CompareOp::Ne) => py_bool(py, self.0 != o.get().0).unbind(),
            _ => py.NotImplemented(),
        }
    }

    fn __repr__(&self) -> String {
        alloc::format!("SigmaProposition(depth={}, leaves={})", self.0.depth(), self.0.leaves())
    }
}

/// Sigma verification of a proof of a proposition (a `SigmaProposition`, or its canonical form as a `Value`) bound to
/// `message`: malformed input is a `SigmaError`, a well-formed proof that does not verify `False`.
#[pyfunction]
fn sigma_verify(
    proposition: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = proof.py();
    call(py, || {
        // every argument's host type, in argument order, before a buffer is copied; then each read once
        let given = SigmaArgument::of(proposition, at(0))?;
        bytes_len(proof, at(1))?;
        bytes_len(message, at(2))?;
        let mut reads = Reads::default();
        let (p, m) = (reads.read(proof, at(1))?, reads.read(message, at(2))?);
        let (p, m) = (reads.get(&p), reads.get(&m));
        let verdict = match given {
            SigmaArgument::Built(prop) => {
                let prop = &prop.get().0;
                py.detach(|| sigma::verify(prop, p, m))
            }
            SigmaArgument::Form(v) => {
                let v = &v.get().0;
                py.detach(|| sigma::verify_value(v, p, m))
            }
        };
        Ok(py_bool(py, verdict.map_err(sigma_error(py))?))
    })
}

/// A sigma proof of a proposition (a `SigmaProposition`, or its canonical form as a `Value`) bound to `message`, from
/// `secrets`, under `seed` (sigma.md section 7): the same arguments give the same proof. A secret is a big-endian
/// integer of any length; one that is not a scalar in `[1, q)` witnesses nothing. A form that does not decode is
/// `InvalidProposition`, holding its `SigmaError`; secrets that do not satisfy the proposition are
/// `UnsatisfiedProposition` (`SigmaProverError`).
#[pyfunction]
fn sigma_prove(
    proposition: &Bound<'_, PyAny>,
    secrets: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    seed: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = proposition.py();
    call(py, || {
        // every argument's host type, in argument order (each secret where it stands), checked without copying any,
        // before anything is read, decoded or proved
        let given = SigmaArgument::of(proposition, at(0))?;
        let listed = items(secrets, at(1))?;
        for (i, w) in listed.iter().enumerate() {
            bytes_len(w, at(1).element(i))?;
        }
        bytes_len(message, at(2))?;
        bytes_len(seed, at(3))?;
        let mut copies = SecretCopies::default();
        let held =
            listed.iter().enumerate().map(|(i, w)| copies.read(w, at(1).element(i))).collect::<Result<Vec<_>, _>>()?;
        let m = bytes(message, at(2))?;
        let s = copies.read(seed, at(3))?;
        let ws: Vec<&[u8]> = held.iter().map(|w| copies.get(w)).collect();
        let s = copies.get(&s);
        let proof = match given {
            SigmaArgument::Built(p) => {
                let p = &p.get().0;
                py.detach(|| sigma::prove_with_seed(p, &ws, &m, s))
            }
            SigmaArgument::Form(v) => {
                let v = &v.get().0;
                py.detach(|| sigma::prove_value_with_seed(v, &ws, &m, s))
            }
        };
        Ok(py_bytes(py, &proof.map_err(|e| e.refuse(py))?))
    })
}

/// A copy of a mutable buffer holding a secret (a `bytearray` or a `memoryview`), in storage wiped when it drops, refused
/// as [`bytes`] refuses what is not bytes. A live `memoryview` (which cannot be subclassed, so reading its attributes,
/// taking its buffer, iterating, indexing, slicing or casting it runs no caller code) is copied in C order, as
/// `tobytes()` reads it, into the wiped storage as its layout allows ([`ViewRead`]), never through a temporary of
/// Python's. [`bytes`] reads the rest by `tobytes()`, an intermediate `bytes` Python frees unwiped: a released view
/// (which it refuses), the one Python hands a `__release_buffer__` method (whose buffer cannot be taken again), and
/// [`ViewRead::Unread`]. Any other error is raised as it is.
fn secret_copy<'py>(obj: &Bound<'py, PyAny>, at: At) -> Result<Zeroizing<Vec<u8>>, Fail<'py>> {
    if let Ok(b) = obj.cast::<PyByteArray>() {
        return Ok(Zeroizing::new(b.to_vec()));
    }
    if obj.is_instance_of::<PyMemoryView>()
        && let Some(copy) = live_view_copy(obj)?
    {
        return Ok(copy);
    }
    // `bytes` gives a fresh vector of its own for anything it accepts here, moved, not copied, into the wiped storage
    Ok(Zeroizing::new(bytes(obj, at)?.into_owned()))
}

/// A `memoryview`'s bytes in C order, in storage wiped when it drops; `None` for one [`bytes`] reads: a released or
/// restricted view, whose attributes, buffer or cast raise `ValueError` (a live view exports a buffer of all it holds,
/// `PyBUF_FULL_RO`), and [`ViewRead::Unread`]. A scalar view (no dimensions), whose buffer pyo3 does not take, is read
/// as its cast to bytes, the same memory.
fn live_view_copy(view: &Bound<'_, PyAny>) -> PyResult<Option<Zeroizing<Vec<u8>>>> {
    let py = view.py();
    // each name made fallibly: pyo3's `&str` conversion panics, losing Python's `MemoryError`, if it cannot allocate
    let ndim = PyString::from_bytes(py, b"ndim")?;
    let Some(dimensions) = exported(py, view.getattr(ndim).and_then(|n| n.extract::<usize>()))? else {
        return Ok(None);
    };
    let view = if dimensions == 0 {
        let Some(cast) = exported(py, cast_to_bytes(view))? else { return Ok(None) };
        cast
    } else {
        view.clone()
    };
    let Some(buffer) = exported(py, PyUntypedBuffer::get(&view))? else { return Ok(None) };
    view_copy(&view, &buffer)
}

/// What a live view gives, or `None` for `ValueError`: the error of a released view or a restricted one.
fn exported<T>(py: Python<'_>, given: PyResult<T>) -> PyResult<Option<T>> {
    match given {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.is_instance_of::<PyValueError>(py) => Ok(None),
        Err(e) => Err(e),
    }
}

/// How a live `memoryview`'s items reach wiped storage as bytes in C order, from typed facts of its buffer: its item
/// format ([`ItemFormat`]) and its layout. Python copies a buffer whose last dimension is direct (no suboffset) and
/// unit-strided straight into place, row by row, and gathers any other through a temporary of its own
/// (`copy_buffer`, `Objects/memoryobject.c`), which only [`ViewRead::Unread`] is left to. A cast to bytes is the same
/// memory, and `cast` takes any format to bytes from a C-contiguous view.
#[derive(Clone, Copy)]
enum ViewRead {
    /// Items pyo3 reads as `u8` (`B` and `c`), C-contiguous or with their last dimension direct and unit-strided, in
    /// any outer layout: copied whole.
    Rows,
    /// Items of any other format, C-contiguous: cast to bytes and copied whole.
    Cast,
    /// `B` or `c` items of one dimension in any other layout (strided, or indirect): the view's own iterator, each item
    /// one of Python's cached small ints or one-byte `bytes`, so no object is made to hold it.
    Iterated(ByteItem),
    /// `B` or `c` items of several dimensions, the last strided or indirect: read one at a time by index in C order.
    Indexed(ByteItem),
    /// Items of any format, direct, C-contiguous past their first dimension: one slice of the first at a time, each
    /// C-contiguous, cast to bytes and copied.
    Slices,
    /// Any other view whose last dimension is direct and unit-strided (indirect rows of a format other than `B` and
    /// `c`, say): copied by `bytearray`'s constructor, straight into place, into a private `bytearray`, copied out and
    /// wiped in place.
    Staged,
    /// Any other: a view of items neither `B` nor `c`, its last dimension indirect or strided, that is indirect or
    /// strided past its first dimension. Only another exporter's buffer (`NumPy`'s, say) gives one.
    Unread,
}

/// How an item of bytes is read: `B` as an int, `c` as a one-byte `bytes`.
#[derive(Clone, Copy)]
enum ByteItem {
    Int,
    Char,
}

impl ByteItem {
    /// The native single-character format code (with an optional `@`) of bytes a `memoryview` reads item by item.
    fn of(format: &core::ffi::CStr) -> Option<Self> {
        match format.to_bytes() {
            [b'B'] | [b'@', b'B'] => Some(Self::Int),
            [b'c'] | [b'@', b'c'] => Some(Self::Char),
            _ => None,
        }
    }

    fn read(self, item: &Bound<'_, PyAny>) -> PyResult<u8> {
        match self {
            Self::Int => item.extract::<u8>(),
            Self::Char => item.extract::<[u8; 1]>().map(|[b]| b),
        }
    }
}

impl ViewRead {
    fn of(buffer: &PyUntypedBuffer) -> Self {
        let item_size = buffer.item_size();
        // what pyo3 copies as `u8`: `B` and `c`, native or of the byte orders pyo3 0.30.1 takes for native
        let bytes = item_size == 1 && <u8 as Element>::is_compatible_format(buffer.format());
        let (shape, strides, suboffsets) = (buffer.shape(), buffer.strides(), buffer.suboffsets());
        let contiguous = buffer.is_c_contiguous();
        // the layouts Python copies with no temporary: the last dimension direct, its items adjacent
        let rows = contiguous
            || (suboffsets.and_then(<[isize]>::last).is_none_or(|&s| s < 0)
                && strides.last().and_then(|&s| usize::try_from(s).ok()) == Some(item_size));
        // each slice of the first dimension C-contiguous
        let sliced = suboffsets.is_none() && inner_c_contiguous(shape, strides, item_size);
        match ByteItem::of(buffer.format()) {
            _ if bytes && rows => Self::Rows,
            _ if contiguous => Self::Cast,
            Some(item) if shape.len() == 1 => Self::Iterated(item),
            Some(item) => Self::Indexed(item),
            None if sliced => Self::Slices,
            None if rows => Self::Staged,
            None => Self::Unread,
        }
    }
}

/// Whether a direct buffer is C-contiguous past its first dimension, by Python's own test (`_IsCContiguous`, which
/// passes over a dimension of one item or none): so each slice of its first dimension is C-contiguous.
fn inner_c_contiguous(shape: &[usize], strides: &[isize], item_size: usize) -> bool {
    let mut step = item_size;
    for (&n, &stride) in shape.iter().zip(strides).skip(1).rev() {
        if n > 1 && usize::try_from(stride).ok() != Some(step) {
            return false;
        }
        step = step.saturating_mul(n);
    }
    true
}

/// A live `memoryview`'s bytes in C order, copied into storage wiped when it drops as [`ViewRead`] reads its layout;
/// `None` for [`ViewRead::Unread`]. An empty view is empty storage (`cast` refuses one of several dimensions). An error
/// raised on the way (Python out of memory, say) is raised as it is.
fn view_copy(view: &Bound<'_, PyAny>, buffer: &PyUntypedBuffer) -> PyResult<Option<Zeroizing<Vec<u8>>>> {
    let py = view.py();
    let len = buffer.len_bytes();
    if len == 0 {
        return Ok(Some(Zeroizing::new(Vec::new())));
    }
    let mut copy = zeroed(len)?;
    match ViewRead::of(buffer) {
        ViewRead::Rows => buffer.as_typed::<u8>()?.copy_to_slice(py, &mut copy)?,
        ViewRead::Cast => cast_into(view, &mut copy)?,
        ViewRead::Iterated(item) => {
            for (byte, got) in copy.iter_mut().zip(view.try_iter()?) {
                *byte = item.read(&got?)?;
            }
        }
        ViewRead::Indexed(item) => indexed(view, buffer.shape(), item, &mut copy)?,
        ViewRead::Slices => slices(view, buffer.shape(), &mut copy)?,
        ViewRead::Staged => staged(view, &mut copy)?,
        ViewRead::Unread => return Ok(None),
    }
    Ok(Some(copy))
}

/// Zeroed storage of `len` bytes, wiped when it drops; Python's `MemoryError` if it cannot be had (a view's logical size
/// can be any, its strides zero).
fn zeroed(len: usize) -> PyResult<Zeroizing<Vec<u8>>> {
    let mut copy = Zeroizing::new(Vec::new());
    copy.try_reserve_exact(len).map_err(|_| pyo3::exceptions::PyMemoryError::new_err(()))?;
    copy.resize(len, 0);
    Ok(copy)
}

/// A C-contiguous view cast to bytes by the type's own method (any format to bytes), copied into `into`.
fn cast_into(view: &Bound<'_, PyAny>, into: &mut [u8]) -> PyResult<()> {
    let cast = cast_to_bytes(view)?;
    PyUntypedBuffer::get(&cast)?.as_typed::<u8>()?.copy_to_slice(view.py(), into)
}

/// A view cast to bytes by the type's own method.
fn cast_to_bytes<'py>(view: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let py = view.py();
    let (cast, bytes) = (PyString::from_bytes(py, b"cast")?, PyString::from_bytes(py, b"B")?);
    py.get_type::<PyMemoryView>().getattr(cast)?.call1((view, bytes))
}

/// Bytes of several dimensions read one at a time by index in C order ([`ViewRead::Indexed`]).
fn indexed(view: &Bound<'_, PyAny>, shape: &[usize], item: ByteItem, into: &mut [u8]) -> PyResult<()> {
    let py = view.py();
    let mut position = alloc::vec![0_usize; shape.len()];
    for byte in into.iter_mut() {
        *byte = item.read(&view.get_item(PyTuple::new(py, &position)?)?)?;
        // the next position in C order: the last index fastest
        for (i, &n) in position.iter_mut().zip(shape).rev() {
            *i = i.saturating_add(1);
            if *i < n {
                break;
            }
            *i = 0;
        }
    }
    Ok(())
}

/// One slice of the first dimension at a time ([`ViewRead::Slices`]), each cast and copied into its place.
fn slices(view: &Bound<'_, PyAny>, shape: &[usize], into: &mut [u8]) -> PyResult<()> {
    let py = view.py();
    let Some(&count) = shape.first() else { return Ok(()) };
    let size = into.len().checked_div(count).unwrap_or(0).max(1);
    // a `slice` built by calling its type: `PySlice::new` (pyo3 0.30.1) never releases the ints it passes `PySlice_New`
    let slice = py.get_type::<PySlice>();
    for (i, part) in into.chunks_mut(size).enumerate() {
        cast_into(&view.get_item(slice.call1((i, i.saturating_add(1)))?)?, part)?;
    }
    Ok(())
}

/// A view staged in a private `bytearray` ([`ViewRead::Staged`]) by its constructor, copied into `into` and the
/// `bytearray` wiped in place, copied or not. The zeros it is wiped with are reserved before it is made, so Python
/// allocates nothing between the staging and the wipe; pyo3 boxes the buffer's descriptor on Rust's heap, whose
/// exhaustion aborts the process before the wipe (pyo3 0.30.1 gives no sound safe access to a buffer's cells).
fn staged(view: &Bound<'_, PyAny>, into: &mut [u8]) -> PyResult<()> {
    let py = view.py();
    let zeros = zeroed(into.len())?;
    let staging = PyByteArray::from(view)?;
    let buffer = PyBuffer::<u8>::get(staging.as_any())?;
    // the constructor copies all the view's bytes, as many as `into` holds: both copies are of that length
    let copied = buffer.copy_to_slice(py, into);
    let wiped = buffer.copy_from_slice(py, &zeros);
    copied.and(wiped)
}

/// One secret argument (a key's encoding, a seed, entropy, randomness), read once its type is checked: a `bytes`
/// object's own bytes borrowed (they are immutable, and Python's to free), a `bytearray` or `memoryview` copied
/// ([`secret_copy`]) into storage wiped when the call ends.
enum SecretArg<'a> {
    Borrowed(&'a [u8]),
    Copied(Zeroizing<Vec<u8>>),
}

impl<'a> SecretArg<'a> {
    fn read<'py>(obj: &'a Bound<'py, PyAny>, at: At) -> Result<Self, Fail<'py>> {
        if let Ok(b) = obj.cast::<PyBytes>() {
            return Ok(Self::Borrowed(b.as_bytes()));
        }
        secret_copy(obj, at).map(Self::Copied)
    }
}

impl core::ops::Deref for SecretArg<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Copied(c) => c,
        }
    }
}

/// A call's secret arguments, each read once its type is checked: a `bytes` object's own bytes borrowed (they are
/// immutable, and Python's to free), and each `bytearray` or `memoryview` copied once ([`secret_copy`]), however many
/// times the call names it, into storage wiped when the call ends.
#[derive(Default)]
struct SecretCopies {
    copies: Vec<Zeroizing<Vec<u8>>>,
    by_object: BTreeMap<usize, usize>,
}

impl SecretCopies {
    fn read<'a, 'py>(&mut self, obj: &'a Bound<'py, PyAny>, at: At) -> Result<Held<'a>, Fail<'py>> {
        if let Ok(b) = obj.cast::<PyBytes>() {
            return Ok(Held::Borrowed(b.as_bytes()));
        }
        let key = obj.as_ptr().addr();
        if let Some(&copied) = self.by_object.get(&key) {
            return Ok(Held::Copied(copied));
        }
        let copy = secret_copy(obj, at)?;
        self.copies.push(copy);
        let copied = self.copies.len().saturating_sub(1);
        self.by_object.insert(key, copied);
        Ok(Held::Copied(copied))
    }

    fn get<'s>(&'s self, held: &Held<'s>) -> &'s [u8] {
        match held {
            Held::Borrowed(b) => b,
            Held::Copied(at) => self.copies.get(*at).map_or(&[], |c| c.as_slice()),
        }
    }
}

/// A proposition argument: one built, or a canonical form the callee decodes.
enum SigmaArgument<'a, 'py> {
    Built(&'a Bound<'py, PyProposition>),
    Form(&'a Bound<'py, PyValue>),
}

impl<'a, 'py> SigmaArgument<'a, 'py> {
    fn of(obj: &'a Bound<'py, PyAny>, place: At) -> Result<Self, Fail<'py>> {
        obj.cast::<PyProposition>()
            .map(Self::Built)
            .or_else(|_| obj.cast::<PyValue>().map(Self::Form))
            .map_err(|_| place.refused(HostType::SigmaProposition))
    }
}

/// Sigma verification of a proof of knowledge of `key`'s discrete log.
#[pyfunction]
fn sigma_verify_dlog(
    key: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    proof: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let py = key.py();
    call(py, || {
        let mut reads = Reads::default();
        let (k, m, p) = (reads.read(key, at(0))?, reads.read(message, at(1))?, reads.read(proof, at(2))?);
        let (k, m, p) = (reads.get(&k), reads.get(&m), reads.get(&p));
        Ok(py_bool(py, sigma::verify_dlog_bytes(k, m, p).map_err(sigma_error(py))?))
    })
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<PySigningKey>()?;
    m.add_class::<PyWordList>()?;
    m.add_class::<PyExtendedKey>()?;
    m.add_class::<PyVrfSigningKey>()?;
    m.add_class::<PyKes>()?;
    m.add_class::<PyKesKey>()?;
    m.add_class::<PyProposition>()?;
    m.add_function(wrap_pyfunction!(signing_verify, m)?)?;
    m.add_function(wrap_pyfunction!(signing_decode_verifying_key, m)?)?;
    m.add_function(wrap_pyfunction!(bls_aggregate, m)?)?;
    m.add_function(wrap_pyfunction!(bls_fast_aggregate_verify, m)?)?;
    m.add_function(wrap_pyfunction!(bls_aggregate_verify, m)?)?;
    m.add_function(wrap_pyfunction!(bls_batch_verify, m)?)?;
    m.add_function(wrap_pyfunction!(bls_pop_verify, m)?)?;
    m.add_function(wrap_pyfunction!(ecrecover_address, m)?)?;
    m.add_function(wrap_pyfunction!(eth_address_of_key, m)?)?;
    m.add_function(wrap_pyfunction!(parse_path, m)?)?;
    m.add_function(wrap_pyfunction!(mnemonic_from_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(mnemonic_to_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(mnemonic_to_seed, m)?)?;
    m.add_function(wrap_pyfunction!(bip32_public_child, m)?)?;
    m.add_function(wrap_pyfunction!(icarus_public_child, m)?)?;
    m.add_function(wrap_pyfunction!(vrf_verify, m)?)?;
    m.add_function(wrap_pyfunction!(sigma_verify, m)?)?;
    m.add_function(wrap_pyfunction!(sigma_verify_dlog, m)?)?;
    m.add_function(wrap_pyfunction!(sigma_prove, m)?)?;
    let names = |ns: &[&str]| pyo3::types::PyTuple::new(py, ns.iter().map(|n| PyString::new(py, n)));
    m.add("SIGNING_SCHEMES", names(&SchemeId::ALL.map(SchemeId::name))?)?;
    m.add("SIGNING_SIGNERS", names(&SIGNERS)?)?;
    m.add("SIGNING_VRF_SUITES", names(&SuiteId::ALL.map(SuiteId::name))?)?;
    Ok(())
}
