//! `signing.md` §4: real outputs have exactly the sizes of `shared/schemas/crypto.cddl`. Each output decodes through
//! its generated sized codec (`dilf4s_core::generated::crypto`) to the same bytes, and one byte less does not decode.
//! The Groth16 and SP1 sizes are checked against the SP1 host's proofs and verifying key, committed in
//! `zk_jlvm_v3.json`: this crate verifies them but does not make them.

#![cfg(feature = "sign")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    reason = "tests fail by panicking, and run with std"
)]

#[path = "../../core/tests/common/mod.rs"]
mod common;

use common::{bytes, load};
use dilf4s_core::DecodeFailure;
use dilf4s_core::codec::Codec;
use dilf4s_core::error::DecodeReason;
use dilf4s_core::generated::crypto;
use dilf4s_core::generated::zk_jlvm_vectors::ZkJlvmVectors;
use dilf4s_core::value::Value;
use dilf4s_signing::kes::CardanoSumKes;
use dilf4s_signing::keys::{bip39, icarus};
use dilf4s_signing::{bls, ecdsa, ed25519, ristretto255, schnorr, vrf};

/// The refusal of `actual` bytes where `lower` to `upper` fit.
fn byte_length(actual: usize, lower: usize, upper: usize) -> DecodeFailure {
    // a bound is within the encoding ceiling (32 bits); the measured length is 64-bit
    let bound = |n: usize| u32::try_from(n).unwrap();
    let actual = u64::try_from(actual).unwrap();
    DecodeFailure::new(DecodeReason::ByteLength { actual, lower: bound(lower), upper: Some(bound(upper)) })
}

/// `output` decodes through `codec`, a fixed width, to itself, and one byte less is refused for its length.
fn fits<C>(what: &str, codec: &C, output: &[u8])
where
    C: Codec,
    C::Target: AsRef<[u8]>,
{
    let decoded = codec.decode(&Value::bytes(output.to_vec()));
    assert_eq!(decoded.as_ref().map(AsRef::as_ref).ok(), Some(output), "{what}: {} bytes fit the schema", output.len());
    let short = output.get(1..).unwrap_or_default();
    assert_eq!(
        codec.decode(&Value::bytes(short.to_vec())).err(),
        Some(byte_length(short.len(), output.len(), output.len())),
        "{what}: {} bytes do not",
        short.len()
    );
}

const SEED: [u8; 32] = [7; 32];
const MESSAGE: &[u8] = &[1, 2];

#[test]
fn signing_keys_verifying_keys_and_signatures_of_every_scheme() {
    let (sk, vk) = ed25519::from_seed(&SEED).unwrap();
    fits("ed25519 signing key", &crypto::ED25519_SIGNING_KEY, sk.as_bytes());
    fits("ed25519 verifying key", &crypto::ED25519_VERIFYING_KEY, vk.as_bytes());
    fits("ed25519 signature", &crypto::ED25519_SIGNATURE, sk.sign(MESSAGE).unwrap().as_bytes());

    let (_, entropy) =
        bip39::to_entropy(&format!("{} about", ["abandon"; 11].join(" ")), &bip39::WordList::english()).unwrap();
    let root = icarus::from_entropy(entropy.expose(), "").unwrap();
    fits("ed25519-bip32 signing key", &crypto::ED25519_BIP32_SIGNING_KEY, root.key.to_bytes().as_ref());
    fits("chain code", &crypto::CHAIN_CODE, &root.chain_code);
    fits("ed25519-bip32 signature", &crypto::ED25519_SIGNATURE, root.key.sign(MESSAGE).unwrap().as_bytes());

    let (sk, vk) = ecdsa::p256::from_seed(&SEED).unwrap();
    fits("p256 signing key", &crypto::ECDSA_SIGNING_KEY, sk.to_bytes().as_ref());
    fits("p256 verifying key", &crypto::ECDSA_VERIFYING_KEY, vk.as_bytes());
    fits("p256 signature", &crypto::ECDSA_SIGNATURE, sk.sign(MESSAGE).unwrap().as_bytes());
    let (sk, vk) = ecdsa::secp256k1::from_seed(&SEED).unwrap();
    fits("secp256k1 signing key", &crypto::ECDSA_SIGNING_KEY, sk.to_bytes().as_ref());
    fits("secp256k1 verifying key", &crypto::ECDSA_VERIFYING_KEY, vk.as_bytes());
    fits("secp256k1 signature", &crypto::ECDSA_SIGNATURE, sk.sign(MESSAGE).unwrap().as_bytes());

    let (sk, vk) = schnorr::bip340::from_seed(&SEED).unwrap();
    fits("bip340 signing key", &crypto::SCHNORR_SIGNING_KEY, sk.as_bytes());
    fits("bip340 verifying key", &crypto::SCHNORR_VERIFYING_KEY, vk.as_bytes());
    fits("bip340 signature", &crypto::SCHNORR_SIGNATURE, sk.sign(&SEED, &SEED).unwrap().as_bytes());
    let (sk, vk) = schnorr::tagged::from_seed(&SEED).unwrap();
    fits("tagged schnorr signing key", &crypto::SCHNORR_SIGNING_KEY, sk.as_bytes());
    fits("tagged schnorr verifying key", &crypto::SCHNORR_VERIFYING_KEY, vk.as_bytes());
    fits("tagged schnorr signature", &crypto::SCHNORR_SIGNATURE, sk.sign(MESSAGE, &SEED).unwrap().as_bytes());
    fits("tagged schnorr's BIP-340 message", &crypto::BIP340_MESSAGE, &schnorr::tagged_digest(MESSAGE));

    let (sk, vk) = ristretto255::from_seed(&SEED).unwrap();
    fits("ristretto255 signing key", &crypto::RISTRETTO255_SIGNING_KEY, sk.to_bytes().as_ref());
    fits("ristretto255 verifying key", &crypto::RISTRETTO255_VERIFYING_KEY, vk.as_bytes());
    fits("ristretto255 signature", &crypto::RISTRETTO255_SIGNATURE, sk.sign(MESSAGE, &SEED).unwrap().as_bytes());

    let (sk, vk) = bls::from_seed(&SEED).unwrap();
    fits("bls signing key", &crypto::BLS_SIGNING_KEY, sk.as_bytes());
    fits("bls verifying key", &crypto::BLS_VERIFYING_KEY, vk.as_bytes());
    fits("bls signature", &crypto::BLS_SIGNATURE, sk.sign(MESSAGE).as_bytes());
    fits("bls proof of possession", &crypto::BLS_SIGNATURE, sk.pop_prove().as_bytes());
}

/// BIP-39 entropy is a range (16 to 32 bytes): each length a phrase has fits, and one byte outside the range does not.
#[test]
fn bip39_entropy_of_every_length() {
    let english = bip39::WordList::english();
    for words in [12usize, 15, 18, 21, 24] {
        let entropy = vec![0x5a; words * 4 / 3];
        let phrase = bip39::to_mnemonic(&entropy, &english).unwrap();
        let (_, read) = bip39::to_entropy(&phrase.phrase(), &english).unwrap();
        let decoded = crypto::BIP39_ENTROPY.decode(&Value::bytes(read.expose().to_vec()));
        assert_eq!(decoded.as_deref().ok(), Some(entropy.as_slice()), "bip39 entropy of {words} words fits the schema");
    }
    for outside in [15, 33] {
        assert_eq!(
            crypto::BIP39_ENTROPY.decode(&Value::bytes(vec![0; outside])).err(),
            Some(byte_length(outside, 16, 32)),
            "{outside} bytes of entropy"
        );
    }
}

/// A VRF suite's key pair, proof and output; its signing key is checked by the caller, as its width is the suite's.
fn vrf_suite<S: vrf::Suite>(name: &str) -> Vec<u8> {
    let (sk, vk) = vrf::from_seed::<S>(&SEED).unwrap();
    let (proof, output) = sk.prove(MESSAGE).unwrap();
    fits(&format!("{name} verifying key"), &crypto::VRF_VERIFYING_KEY, vk.as_bytes());
    fits(&format!("{name} proof"), &crypto::VRF_PROOF, proof.as_bytes());
    fits(&format!("{name} output"), &crypto::VRF_OUTPUT, output.as_bytes());
    sk.to_bytes().to_vec()
}

#[test]
fn vrf_keys_proofs_and_outputs() {
    fits("vrf signing key (TAI)", &crypto::VRF_SIGNING_KEY, &vrf_suite::<vrf::Tai>("TAI"));
    fits("vrf signing key (ELL2)", &crypto::VRF_SIGNING_KEY, &vrf_suite::<vrf::Ell2>("ELL2"));
    fits("vrf signing key (draft-03)", &crypto::VRF_DRAFT03_SIGNING_KEY, &vrf_suite::<vrf::Draft03>("draft-03"));
}

#[test]
fn cardano_sum6_kes() {
    let sum6 = CardanoSumKes::SUM6;
    let key = sum6.generate(&SEED).unwrap();
    fits("sum6 signing key", &crypto::SUM6_KES_SIGNING_KEY, key.to_bytes().as_ref());
    fits("sum6 verifying key", &crypto::SUM6_KES_VERIFYING_KEY, &sum6.verifying_key(&key));
    fits("sum6 signature", &crypto::SUM6_KES_SIGNATURE, &sum6.sign(&key, MESSAGE).unwrap());
}

/// The SP1 host's outputs, committed: the guest's verifying key, and the proved call's SP1 proof (a 4-byte verifier
/// selector, then the exit code, vkRoot and nonce, then the Groth16 proof).
#[test]
fn the_sp1_hosts_proofs_and_verifying_key() {
    let v: ZkJlvmVectors = load("zk_jlvm_v3.json");
    fits("sp1 program vkey", &crypto::SP1_PROGRAM_VKEY, &bytes(&v.program_vkey));
    let proofs: Vec<Vec<u8>> = v.calls.iter().filter_map(|c| c.proof_bytes.as_deref().map(bytes)).collect();
    assert_eq!(proofs.len(), 1, "the one call committed with its proof");
    for proof in &proofs {
        fits("sp1 proof", &crypto::SP1_PROOF, proof);
        fits("groth16 proof", &crypto::GROTH16_PROOF, &proof[4 + 32 * 3..]);
    }
}
