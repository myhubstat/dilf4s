//! Ed25519-BIP32 signing keys (Khovratovich-Law, as used by Icarus / CIP-0003; `signing.md` section 1.2).
//!
//! A signing key is the 64-byte extended scalar `kL || kR`. Signatures are ordinary Ed25519 signatures and verify
//! under [`crate::ed25519::verify`] (ZIP-215).

use core::fmt;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ed25519::{NonceHash, Signature, VerifyingKey, sign_expanded};
use crate::error::{CryptoError, CryptoKeyReason, CryptoSubject, SigningScheme};
use crate::util::{invalid_key, sha512, width};

/// Signing key length (`kL || kR`).
pub const SIGNING_KEY_LENGTH: usize = 64;

/// An extended secret key `kL || kR`, with `kL` a multiple of 8 and bit 255 clear.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey {
    kl: [u8; 32],
    kr: [u8; 32],
}

/// Whether `kL` is a multiple of 8 below 2^255 (clamped, and kept so by derivation).
pub(crate) fn valid_kl(kl: &[u8; 32]) -> bool {
    kl.first().is_some_and(|b| b.trailing_zeros() >= 3) && kl.last().is_some_and(|b| b & 0x80 == 0)
}

impl SigningKey {
    /// Decodes `kL || kR`: a wrong length is `InvalidEncoding`, an unclamped `kL` is `InvalidKey`. The halves are
    /// copied into the key alone, which is wiped when it drops, refused or not.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let subject = CryptoSubject::SigningKey { scheme: SigningScheme::Ed25519Bip32 };
        let bytes: &[u8; 64] = bytes.try_into().map_err(|_| width(subject, SIGNING_KEY_LENGTH, bytes.len()))?;
        let mut key = Self { kl: [0; 32], kr: [0; 32] };
        let (kl, kr) = bytes.split_at(32);
        key.kl.copy_from_slice(kl);
        key.kr.copy_from_slice(kr);
        if valid_kl(&key.kl) { Ok(key) } else { Err(invalid_key(CryptoKeyReason::Ed25519Bip32Scalar)) }
    }

    /// A key with any `kL`, clamped or not. Only for interoperating with legacy test data whose keys are
    /// unclamped; such keys are not BIP32-Ed25519 keys and derivation from them is meaningless.
    #[doc(hidden)]
    pub const fn from_parts_unchecked(kl: [u8; 32], kr: [u8; 32]) -> Self {
        Self { kl, kr }
    }

    /// `kL || kR`.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 64]> {
        zeroize::Zeroizing::new(crate::util::join(&self.kl, &self.kr))
    }

    pub(crate) const fn kl(&self) -> &[u8; 32] {
        &self.kl
    }

    pub(crate) const fn kr(&self) -> &[u8; 32] {
        &self.kr
    }

    /// `kL mod L`, wiped when it drops.
    fn scalar(&self) -> zeroize::Zeroizing<Scalar> {
        zeroize::Zeroizing::new(Scalar::from_bytes_mod_order(self.kl))
    }

    /// `A = [kL mod L]B`.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from_point(EdwardsPoint::mul_base(&self.scalar()))
    }

    /// `r = SHA-512(kR || M) mod L`, `R = [r]B`, `S = (r + SHA-512(R || A || M) kL) mod L`. A nonce of zero, which
    /// no input is known to reach, is refused (`InvalidKey` of reason `ZeroNonce`) before anything is multiplied: its
    /// signature would give the key away.
    pub fn sign(&self, message: &[u8]) -> Result<Signature, CryptoError> {
        self.sign_with(sha512, message)
    }

    /// [`Self::sign`] with `nonce_hash` in SHA-512's place for the nonce: the seam a test makes give zero.
    fn sign_with(&self, nonce_hash: NonceHash, message: &[u8]) -> Result<Signature, CryptoError> {
        sign_expanded(nonce_hash, &self.scalar(), &self.kr, message).map(Signature::from_array)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ed25519_bip32::SigningKey(<redacted>)")
    }
}

impl PartialEq for SigningKey {
    fn eq(&self, other: &Self) -> bool {
        (self.kl.ct_eq(&other.kl) & self.kr.ct_eq(&other.kr)).into()
    }
}

impl Eq for SigningKey {}

#[cfg(test)]
mod zero_nonce {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::SigningKey;
    use crate::ed25519::NonceHash;
    use crate::util::sha512;
    use crate::util::zero_nonce::{REFUSAL, order, zero};

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[0x10; 64]).unwrap()
    }

    /// `r = H(kR || M) mod L` of zero is refused, exactly, before anything is multiplied (`sign_expanded`).
    #[test]
    fn a_nonce_reducing_to_zero_is_refused_typed() {
        let hashes: [NonceHash; 2] = [zero, order];
        for hash in hashes {
            assert_eq!(key().sign_with(hash, b"a nonce of zero"), Err(REFUSAL));
        }
    }

    /// With SHA-512, the seam is the public signer, byte for byte.
    #[test]
    fn the_seam_with_sha512_is_the_signer() {
        assert_eq!(key().sign_with(sha512, b"m"), key().sign(b"m"));
    }
}
