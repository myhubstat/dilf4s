//! Schnorr signatures over ristretto255 that verify under the FROST(ristretto255, SHA-512) rule (RFC 9591;
//! `signing.md` section 1.5), so a threshold group signature verifies too. The signer is dilf4s's own hedged-nonce
//! construction, not FROST's.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity as _;

use crate::error::{CryptoEncodingReason, CryptoError, CryptoKeyReason, CryptoSubject, SigningScheme};
use crate::util::{exact, halves, invalid_key, malformed, sha512};

/// The scheme, as an error names it.
const SCHEME: SigningScheme = SigningScheme::Ristretto255Schnorr;

/// Verifying key length.
pub const VERIFYING_KEY_LENGTH: usize = 32;
/// Signature length (`R || z`).
pub const SIGNATURE_LENGTH: usize = 64;
/// Secret key length (little-endian canonical scalar).
pub const SIGNING_KEY_LENGTH: usize = 32;
/// Nonce randomness length.
pub const RANDOMNESS_LENGTH: usize = 32;

const CONTEXT: &[u8] = b"FROST-RISTRETTO255-SHA512-v1";

/// `H2` (`"chal"`) or the signer's nonce hash `Hn` (`"hedged-nonce-v1"`): `SHA-512(ctx || label || parts...) mod L`.
fn hash_to_scalar(label: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut all: alloc::vec::Vec<&[u8]> = alloc::vec![CONTEXT, label];
    all.extend_from_slice(parts);
    Scalar::from_bytes_mod_order_wide(&sha512(&all))
}

/// Why bytes are no element `DeserializeElement` accepts.
enum ElementFault {
    /// Not a canonical encoding.
    NotAPoint,
    /// The identity.
    Identity,
}

/// RFC 9591 `DeserializeElement`: a canonical encoding (checked first) of a non-identity element.
fn element(bytes: &[u8; 32]) -> Result<RistrettoPoint, ElementFault> {
    let point = CompressedRistretto(*bytes).decompress().ok_or(ElementFault::NotAPoint)?;
    if point.is_identity() { Err(ElementFault::Identity) } else { Ok(point) }
}

/// A canonical, non-identity ristretto255 element.
#[derive(Clone, Copy, Debug)]
pub struct VerifyingKey {
    bytes: [u8; 32],
    point: RistrettoPoint,
}

impl VerifyingKey {
    /// Decodes 32 bytes: a wrong length is `InvalidEncoding`; a non-canonical encoding (`NotAPoint`), then the identity
    /// (`Identity`), `InvalidKey`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; 32] = exact(CryptoSubject::VerifyingKey { scheme: SCHEME }, bytes)?;
        let point = element(&bytes).map_err(|fault| {
            invalid_key(match fault {
                ElementFault::NotAPoint => CryptoKeyReason::NotAPoint { scheme: SCHEME },
                ElementFault::Identity => CryptoKeyReason::Identity { scheme: SCHEME },
            })
        })?;
        Ok(Self { bytes, point })
    }

    /// The encoding.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for VerifyingKey {}

/// A signature `R || z` with `R` a canonical non-identity element and `z` a canonical scalar.
#[derive(Clone, Copy, Debug)]
pub struct Signature {
    bytes: [u8; 64],
    r: RistrettoPoint,
    z: Scalar,
}

impl Signature {
    /// Decodes 64 bytes; anything but `R (canonical, non-identity) || z (canonical)` is `InvalidEncoding`, checked in
    /// that order: `R`'s encoding (`NotAPoint`), `R` the identity (`Identity`), then `z` (`ScalarRange`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        const SUBJECT: CryptoSubject = CryptoSubject::Signature { scheme: SCHEME };
        let bytes: [u8; 64] = exact(SUBJECT, bytes)?;
        let (r_bytes, z_bytes) = halves(&bytes);
        let r = element(&r_bytes).map_err(|fault| {
            malformed(
                SUBJECT,
                match fault {
                    ElementFault::NotAPoint => CryptoEncodingReason::NotAPoint,
                    ElementFault::Identity => CryptoEncodingReason::Identity,
                },
            )
        })?;
        let z = Option::<Scalar>::from(Scalar::from_canonical_bytes(z_bytes))
            .ok_or_else(|| malformed(SUBJECT, CryptoEncodingReason::ScalarRange))?;
        Ok(Self { bytes, r, z })
    }

    /// The encoding.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.bytes
    }
}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Signature {}

/// `[z]G == R + [c]PK` with `c = H2(R || PK || M)`.
pub fn verify(key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool {
    let (r_bytes, _) = halves(&signature.bytes);
    let c = hash_to_scalar(b"chal", &[&r_bytes, &key.bytes, message]);
    RistrettoPoint::mul_base(&signature.z) == signature.r + key.point * c
}

/// Verification over raw encodings: the key's and the signature's widths, then the key, then the signature
/// ([`crate::scheme::Scheme::verify_bytes`]).
pub fn verify_bytes(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
    <crate::scheme::Ristretto255Schnorr as crate::scheme::Scheme>::verify_bytes(key, message, signature)
}

#[cfg(feature = "sign")]
pub use signing::{SigningKey, from_seed};

#[cfg(feature = "sign")]
mod signing {
    use core::fmt;

    use curve25519_dalek::ristretto::RistrettoPoint;
    use curve25519_dalek::scalar::Scalar;
    use subtle::ConstantTimeEq as _;
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    use super::{CONTEXT, SCHEME, Signature, VerifyingKey, hash_to_scalar};
    use crate::error::{CryptoError, CryptoKeyReason, CryptoSubject};
    use crate::util::{exact, invalid_key, join, sha512};

    /// The hash the signer reduces its nonce from: SHA-512, or, in a test, one that gives zero.
    type NonceHash = fn(&[&[u8]]) -> [u8; 64];

    /// The nonce `Hn(parts) = H(ctx || "hedged-nonce-v1" || parts...) mod L`, as [`hash_to_scalar`] makes it, with
    /// `H` = `nonce_hash` (SHA-512 but in a test).
    pub(super) fn nonce(nonce_hash: NonceHash, parts: &[&[u8]]) -> Scalar {
        let mut all: alloc::vec::Vec<&[u8]> = alloc::vec![CONTEXT, b"hedged-nonce-v1"];
        all.extend_from_slice(parts);
        Scalar::from_bytes_mod_order_wide(&nonce_hash(&all))
    }

    /// A canonical, non-zero scalar.
    #[derive(Clone, Zeroize, ZeroizeOnDrop)]
    pub struct SigningKey {
        scalar: Scalar,
    }

    impl SigningKey {
        /// Decodes 32 little-endian bytes: a wrong length is `InvalidEncoding`, a non-canonical or zero scalar
        /// `InvalidKey`.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
            let bytes = Zeroizing::new(exact::<32>(CryptoSubject::SigningKey { scheme: SCHEME }, bytes)?);
            let scalar: Option<Scalar> = Scalar::from_canonical_bytes(*bytes).into();
            scalar
                .filter(|s| *s != Scalar::ZERO)
                .map(|scalar| Self { scalar })
                .ok_or_else(|| invalid_key(CryptoKeyReason::ScalarRange { scheme: SCHEME }))
        }

        /// The little-endian scalar.
        pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
            Zeroizing::new(self.scalar.to_bytes())
        }

        /// `PK = [sk]G`.
        pub fn verifying_key(&self) -> VerifyingKey {
            let point = RistrettoPoint::mul_base(&self.scalar);
            VerifyingKey { bytes: point.compress().to_bytes(), point }
        }

        /// Signing with explicit nonce randomness `a` (32 bytes, fresh per signature in production):
        /// `k = Hn(a || sk || M)`, `R = [k]G`, `c = H2(R || PK || M)`, `z = k + c sk` (`signing.md` 1.5). The nonce is
        /// bound to the message, so repeating `a` for another message no longer forces a repeated nonce. A nonce of
        /// zero, which no input is known to reach, is refused (`InvalidKey` of reason `ZeroNonce`) before anything is
        /// multiplied: its signature would give the key away (and its `R`, the identity, no decoder accepts).
        pub fn sign(&self, message: &[u8], randomness: &[u8; 32]) -> Result<Signature, CryptoError> {
            self.sign_with(sha512, message, randomness)
        }

        /// [`Self::sign`] with `nonce_hash` in SHA-512's place for `Hn`: the seam a test makes give zero.
        pub(crate) fn sign_with(
            &self,
            nonce_hash: NonceHash,
            message: &[u8],
            randomness: &[u8; 32],
        ) -> Result<Signature, CryptoError> {
            let sk = self.to_bytes();
            let k = Zeroizing::new(nonce(nonce_hash, &[randomness, &*sk, message]));
            if *k == Scalar::ZERO {
                return Err(invalid_key(CryptoKeyReason::ZeroNonce));
            }
            let r = RistrettoPoint::mul_base(&k);
            let r_bytes = r.compress().to_bytes();
            let pk = self.verifying_key();
            let c = hash_to_scalar(b"chal", &[&r_bytes, &pk.bytes, message]);
            let z = *k + c * self.scalar;
            Ok(Signature { bytes: join(&r_bytes, &z.to_bytes()), r, z })
        }

        /// Signing with nonce randomness drawn from `rng`: a generator that fails is `Randomness`, holding its error;
        /// a nonce of zero is refused, as by [`Self::sign`].
        pub fn sign_with_rng<R: rand_core::CryptoRng + rand_core::RngCore + ?Sized>(
            &self,
            message: &[u8],
            rng: &mut R,
        ) -> Result<Signature, crate::error::RngError<CryptoError>> {
            self.sign_with_rng_using(sha512, message, rng)
        }

        /// [`Self::sign_with_rng`] with `nonce_hash` in SHA-512's place for `Hn`: the seam a test makes give zero.
        pub(crate) fn sign_with_rng_using<R: rand_core::CryptoRng + rand_core::RngCore + ?Sized>(
            &self,
            nonce_hash: NonceHash,
            message: &[u8],
            rng: &mut R,
        ) -> Result<Signature, crate::error::RngError<CryptoError>> {
            let mut a = Zeroizing::new([0u8; 32]);
            rng.try_fill_bytes(&mut *a).map_err(crate::error::RngError::Randomness)?;
            Ok(self.sign_with(nonce_hash, message, &a)?)
        }
    }

    impl fmt::Debug for SigningKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("ristretto255::SigningKey(<redacted>)")
        }
    }

    impl PartialEq for SigningKey {
        fn eq(&self, other: &Self) -> bool {
            self.scalar.ct_eq(&other.scalar).into()
        }
    }

    impl Eq for SigningKey {}

    /// Seed derivation (`signing.md` section 1.7): `SHA-512(seed) mod L`, which must be non-zero.
    pub fn from_seed(seed: &[u8]) -> Result<(SigningKey, VerifyingKey), CryptoError> {
        let seed = Zeroizing::new(exact::<32>(CryptoSubject::RistrettoSeed, seed)?);
        let wide = Zeroizing::new(sha512(&[&*seed]));
        let scalar = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
        let sk = SigningKey::from_bytes(&*Zeroizing::new(scalar.to_bytes()))?;
        let vk = sk.verifying_key();
        Ok((sk, vk))
    }
}

#[cfg(all(test, feature = "sign"))]
mod zero_nonce {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::signing::nonce;
    use super::{SigningKey, from_seed, hash_to_scalar, verify};
    use crate::ed25519::NonceHash;
    use crate::error::RngError;
    use crate::util::sha512;
    use crate::util::zero_nonce::{REFUSAL, one, order, zero};

    fn key() -> SigningKey {
        from_seed(&[9; 32]).unwrap().0
    }

    /// `k = Hn(a || sk || M)` of zero (zero, or L itself, reduced) is refused, exactly, before `[k]G` is computed.
    #[test]
    fn a_nonce_reducing_to_zero_is_refused_typed() {
        let hashes: [NonceHash; 2] = [zero, order];
        for hash in hashes {
            assert_eq!(key().sign_with(hash, b"a nonce of zero", &[7; 32]), Err(REFUSAL));
        }
    }

    /// Only zero is refused: a nonce of one signs, and the signature verifies.
    #[test]
    fn a_nonce_of_one_signs_and_verifies() {
        let signature = key().sign_with(one, b"m", &[7; 32]).unwrap();
        assert!(verify(&key().verifying_key(), b"m", &signature));
    }

    /// With SHA-512, the seam's nonce is `Hn` and the seam is the public signer, byte for byte.
    #[test]
    fn the_seam_with_sha512_is_the_signer() {
        let sk = key().to_bytes();
        let parts: [&[u8]; 3] = [&[7; 32], sk.as_slice(), b"m"];
        assert_eq!(nonce(sha512, &parts), hash_to_scalar(b"hedged-nonce-v1", &parts));
        assert_eq!(key().sign_with(sha512, b"m", &[7; 32]), key().sign(b"m", &[7; 32]));
    }

    /// A generator that gives sevens, and counts the bytes it gave.
    struct Sevens(usize);

    impl rand_core::RngCore for Sevens {
        fn next_u32(&mut self) -> u32 {
            rand_core::impls::next_u32_via_fill(self)
        }
        fn next_u64(&mut self) -> u64 {
            rand_core::impls::next_u64_via_fill(self)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(7);
            self.0 = self.0.saturating_add(dest.len());
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl rand_core::CryptoRng for Sevens {}

    /// Through `sign_with_rng`, a nonce reducing to zero is the signer's refusal, `Refused` holding exactly
    /// `InvalidKey` of reason `ZeroNonce`, never the generator's: the 32 bytes are drawn, then the nonce refused.
    #[test]
    fn a_zero_nonce_from_drawn_randomness_is_the_signer_s_refusal() {
        let hashes: [NonceHash; 2] = [zero, order];
        for hash in hashes {
            let mut rng = Sevens(0);
            match key().sign_with_rng_using(hash, b"a nonce of zero", &mut rng) {
                Err(RngError::Refused(e)) => assert_eq!(e, REFUSAL),
                other => panic!("expected the zero nonce's refusal, got {other:?}"),
            }
            assert_eq!(rng.0, 32, "the randomness was drawn first");
        }
        let signature = key().sign_with_rng_using(one, b"m", &mut Sevens(0)).unwrap();
        assert!(verify(&key().verifying_key(), b"m", &signature), "a nonce of one signs");
        assert_eq!(
            key().sign_with_rng_using(sha512, b"m", &mut Sevens(0)).unwrap(),
            key().sign_with_rng(b"m", &mut Sevens(0)).unwrap(),
            "with SHA-512 the seam is the public signer"
        );
        assert_eq!(key().sign_with_rng(b"m", &mut Sevens(0)).unwrap(), key().sign(b"m", &[7; 32]).unwrap());
    }
}
