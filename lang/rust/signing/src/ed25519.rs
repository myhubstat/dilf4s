//! Ed25519 (`signing.md` section 1.1): RFC 8032 signing, **ZIP-215** verification (the consensus rule), RFC 8032
//! strict verification, and libsodium's `crypto_sign_ed25519_verify_detached` rule for compatibility (Cardano KES
//! leaves).
//!
//! Both verifiers are written on curve25519-dalek, whose `CompressedEdwardsY::decompress` accepts non-canonical `y`
//! and the sign bit on `x = 0` (ZIP-215's decoding). Neither of ed25519-dalek's verifiers is either rule.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;

use crate::error::{CryptoError, CryptoKeyReason, CryptoSubject, SigningScheme};
use crate::scheme::Scheme as _;
use crate::util::{canonical_y, exact, halves, invalid_key, sha512};

/// Verifying key length.
pub const VERIFYING_KEY_LENGTH: usize = 32;
/// Signature length (`R || S`).
pub const SIGNATURE_LENGTH: usize = 64;
/// Secret key (seed) length.
pub const SIGNING_KEY_LENGTH: usize = 32;

/// A verifying key that decodes to a curve point under ZIP-215 (non-canonical encodings allowed).
#[derive(Clone, Copy, Debug)]
pub struct VerifyingKey {
    bytes: [u8; 32],
    point: EdwardsPoint,
}

impl VerifyingKey {
    /// Decodes 32 bytes: a wrong length is `InvalidEncoding`, a non-point `InvalidKey`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; 32] = exact(CryptoSubject::VerifyingKey { scheme: SigningScheme::Ed25519 }, bytes)?;
        let point = decode_zip215(&bytes)
            .ok_or_else(|| invalid_key(CryptoKeyReason::NotAPoint { scheme: SigningScheme::Ed25519 }))?;
        Ok(Self { bytes, point })
    }

    /// The encoding, exactly as given.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    #[cfg(feature = "sign")]
    pub(crate) fn from_point(point: EdwardsPoint) -> Self {
        Self { bytes: point.compress().to_bytes(), point }
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for VerifyingKey {}

/// A 64-byte signature `R || S`. Only the length is checked: a non-canonical `S`, or an `R` that does not decode,
/// verifies `false`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature([u8; 64]);

impl Signature {
    /// Decodes 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        exact(CryptoSubject::Signature { scheme: SigningScheme::Ed25519 }, bytes).map(Self)
    }

    /// The encoding.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    #[cfg(feature = "sign")]
    pub(crate) const fn from_array(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

/// ZIP-215 decoding: any `y` (reduced mod p) that is on the curve, any sign bit. `y` is reduced here rather than left
/// to `decompress`: upstream curve25519-dalek reduces it, but SP1's patch refuses a non-canonical `y` in the zkVM
/// guest, so reducing first gives both the same accept set. Only the decoding changes; the challenge hashes the
/// encodings as given.
pub(crate) fn decode_zip215(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(reduce_y(bytes)).decompress()
}

/// The encoding with `y` reduced mod p and the sign bit kept. A `y` from `p = 2^255 - 19` to `2^255 - 1` is `p + d`
/// with `d < 19`: its low byte is `0xed + d` and its other 247 bits are ones, so it reduces to `d`.
fn reduce_y(bytes: &[u8; 32]) -> [u8; 32] {
    if canonical_y(bytes) {
        *bytes
    } else {
        let mut out = [0u8; 32];
        if let (Some(low), Some(b)) = (out.first_mut(), bytes.first()) {
            *low = b.saturating_sub(0xed);
        }
        if let (Some(high), Some(b)) = (out.last_mut(), bytes.last()) {
            *high = b & 0x80;
        }
        out
    }
}

fn canonical_scalar(bytes: &[u8; 32]) -> Option<Scalar> {
    Scalar::from_canonical_bytes(*bytes).into()
}

/// `k = SHA-512(R || A || M) mod L`, over the encodings as given.
fn challenge(r: &[u8; 32], a: &[u8; 32], message: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&sha512(&[r, a, message]))
}

/// ZIP-215: `S < L`, `A` and `R` decode, and `[8]([S]B - R - [k]A) = 0`.
pub fn verify(key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool {
    let (r_bytes, s_bytes) = halves(&signature.0);
    let (Some(r), Some(s)) = (decode_zip215(&r_bytes), canonical_scalar(&s_bytes)) else {
        return false;
    };
    let k = challenge(&r_bytes, &key.bytes, message);
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&-k, &key.point, &s) - r;
    check.mul_by_cofactor().is_identity()
}

/// A canonical encoding (`y < p`, no sign bit on `x = 0`) of a point not of small order: it decodes and re-encodes to
/// itself.
fn strict_point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    decode_zip215(bytes).filter(|p| p.compress().to_bytes() == *bytes && !p.is_small_order())
}

/// Strict (RFC 8032 section 5.1.7): `S < L`; `A` and `R` canonical encodings, neither of small order; and
/// `[8]([S]B - R - [k]A) = 0`. It accepts a subset of what ZIP-215 accepts.
pub fn verify_strict(key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool {
    let (r_bytes, s_bytes) = halves(&signature.0);
    let (Some(a), Some(r), Some(s)) = (strict_point(&key.bytes), strict_point(&r_bytes), canonical_scalar(&s_bytes))
    else {
        return false;
    };
    let k = challenge(&r_bytes, &key.bytes, message);
    let check = EdwardsPoint::vartime_double_scalar_mul_basepoint(&-k, &a, &s) - r;
    check.mul_by_cofactor().is_identity()
}

/// libsodium's rule: `S < L`; `A` with canonical `y` and not of small order; and `[S]B - [k]A`, computed
/// cofactorless, encodes exactly to `R` and is not of small order.
pub fn verify_libsodium(key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool {
    let (r_bytes, s_bytes) = halves(&signature.0);
    if !canonical_y(&key.bytes) || key.point.is_small_order() {
        return false;
    }
    let Some(s) = canonical_scalar(&s_bytes) else {
        return false;
    };
    let k = challenge(&r_bytes, &key.bytes, message);
    let r = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &-key.point, &s);
    r.compress().to_bytes() == r_bytes && !r.is_small_order()
}

/// ZIP-215 verification over raw encodings: the key's and the signature's widths, then the key, then the signature
/// ([`Scheme::verify_bytes`]).
pub fn verify_bytes(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
    crate::scheme::Ed25519::verify_bytes(key, message, signature)
}

/// Strict verification over raw encodings, decoded as [`verify_bytes`] decodes them.
pub fn verify_strict_bytes(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
    crate::scheme::Ed25519Strict::verify_bytes(key, message, signature)
}

/// libsodium verification over raw encodings, decoded as [`verify_bytes`] decodes them.
pub fn verify_libsodium_bytes(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
    crate::scheme::Ed25519Libsodium::verify_bytes(key, message, signature)
}

#[cfg(feature = "sign")]
pub use signing::{SigningKey, from_seed};

#[cfg(feature = "sign")]
mod signing {
    use core::fmt;

    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::Scalar;
    use subtle::ConstantTimeEq;
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    use super::{Signature, VerifyingKey};
    use crate::error::{CryptoError, CryptoKeyReason, CryptoSubject, SigningScheme};
    use crate::util::{exact, invalid_key, join, sha512};

    /// An RFC 8032 secret key: the 32-byte seed.
    #[derive(Clone, Zeroize, ZeroizeOnDrop)]
    pub struct SigningKey {
        seed: [u8; 32],
    }

    impl SigningKey {
        /// Any 32 bytes are a seed; a wrong length is `InvalidEncoding`.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
            exact(CryptoSubject::SigningKey { scheme: SigningScheme::Ed25519 }, bytes).map(|seed| Self { seed })
        }

        /// The seed.
        pub const fn as_bytes(&self) -> &[u8; 32] {
            &self.seed
        }

        /// `A = [s]B` for the clamped scalar `s` of `SHA-512(seed)[0:32]`.
        pub fn verifying_key(&self) -> VerifyingKey {
            let (s, _) = expand(&self.seed);
            VerifyingKey::from_point(EdwardsPoint::mul_base(&s))
        }

        /// RFC 8032 section 5.1.6 (pure Ed25519, no context). A nonce of zero, which no input is known to reach, is
        /// refused (`InvalidKey` of reason `ZeroNonce`) before anything is multiplied: its signature would give the
        /// key away.
        pub fn sign(&self, message: &[u8]) -> Result<Signature, CryptoError> {
            self.sign_with(sha512, message)
        }

        /// [`Self::sign`] with `nonce_hash` in SHA-512's place for the nonce: the seam a test makes give zero.
        pub(crate) fn sign_with(&self, nonce_hash: NonceHash, message: &[u8]) -> Result<Signature, CryptoError> {
            let (s, prefix) = expand(&self.seed);
            sign_expanded(nonce_hash, &s, &prefix, message).map(Signature::from_array)
        }
    }

    impl fmt::Debug for SigningKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("ed25519::SigningKey(<redacted>)")
        }
    }

    impl PartialEq for SigningKey {
        fn eq(&self, other: &Self) -> bool {
            self.seed.ct_eq(&other.seed).into()
        }
    }

    impl Eq for SigningKey {}

    /// Ed25519 seed derivation (`signing.md` section 1.7): the seed is the key.
    pub fn from_seed(seed: &[u8]) -> Result<(SigningKey, VerifyingKey), CryptoError> {
        let sk = SigningKey::from_bytes(seed)?;
        let vk = sk.verifying_key();
        Ok((sk, vk))
    }

    /// The clamped secret scalar (reduced mod L, which `[s]B` cannot tell apart) and the nonce prefix, each wiped when
    /// it drops, as the hash they are cut from is.
    pub(crate) fn expand(seed: &[u8; 32]) -> (Zeroizing<Scalar>, Zeroizing<[u8; 32]>) {
        let h = Zeroizing::new(sha512(&[seed]));
        let mut lo = Zeroizing::new([0u8; 32]);
        let mut prefix = Zeroizing::new([0u8; 32]);
        let (a, b) = h.split_at(32);
        lo.copy_from_slice(a);
        prefix.copy_from_slice(b);
        clamp(&mut lo);
        (Zeroizing::new(Scalar::from_bytes_mod_order(*lo)), prefix)
    }

    /// RFC 8032 clamping, in place: the secret half is never copied out to be clamped.
    pub(crate) fn clamp(bytes: &mut [u8; 32]) {
        if let Some(first) = bytes.first_mut() {
            *first &= 0xf8;
        }
        if let Some(last) = bytes.last_mut() {
            *last = (*last & 0x7f) | 0x40;
        }
    }

    /// The hash a signer reduces its nonce from: SHA-512, or, in a test, one that gives zero.
    pub(crate) type NonceHash = fn(&[&[u8]]) -> [u8; 64];

    /// `r = H(prefix || M) mod L`, `R = [r]B`, `A = [s]B`, `S = r + SHA-512(R || A || M) s mod L`: RFC 8032's signing
    /// (section 5.1.6) by a secret scalar `s`, for Ed25519, Ed25519-BIP32 and the KES leaves, with `H` = `nonce_hash`
    /// (SHA-512 but in a test). A nonce of zero is refused (`InvalidKey` of reason `ZeroNonce`) before anything is
    /// multiplied: its signature, the identity as `R` and `k s` as `S`, would give the key away. No input is known to
    /// reach it. The nonce, and the hash it is reduced from, are wiped when signing ends.
    pub(crate) fn sign_expanded(
        nonce_hash: NonceHash,
        s: &Scalar,
        prefix: &[u8; 32],
        message: &[u8],
    ) -> Result<[u8; 64], CryptoError> {
        let wide = Zeroizing::new(nonce_hash(&[prefix, message]));
        let r = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
        if *r == Scalar::ZERO {
            return Err(invalid_key(CryptoKeyReason::ZeroNonce));
        }
        let a = EdwardsPoint::mul_base(s).compress().to_bytes();
        let r_point = EdwardsPoint::mul_base(&r).compress().to_bytes();
        let k = Scalar::from_bytes_mod_order_wide(&sha512(&[&r_point, &a, message]));
        // k s is as secret as s: held, as r is, until S = r + k s is formed
        let ks = Zeroizing::new(k * s);
        Ok(join(&r_point, &(*r + *ks).to_bytes()))
    }
}

#[cfg(feature = "sign")]
pub(crate) use signing::{NonceHash, sign_expanded};
#[cfg(feature = "sign")]
#[allow(unused_imports, reason = "used by the VRF")]
pub(crate) use signing::{clamp, expand};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects, reason = "tests")]

    use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::Identity;

    use super::{decode_zip215, reduce_y, strict_point};
    use crate::util::canonical_y;

    /// `p + d` (`d < 19`), little-endian, with the sign bit `sign`.
    fn non_canonical(d: u8, sign: u8) -> [u8; 32] {
        let mut out = [0xff; 32];
        out[0] = 0xed + d;
        out[31] = 0x7f | sign;
        out
    }

    /// `p - 1`, that is `y = -1`, with the sign bit `sign`.
    fn minus_one(sign: u8) -> [u8; 32] {
        let mut out = non_canonical(0, sign);
        out[0] = 0xec;
        out
    }

    #[test]
    fn a_non_canonical_y_decodes_as_upstream_reduces_it() {
        let mut decodable = 0;
        for d in 0..19u8 {
            for sign in [0u8, 0x80] {
                let encoding = non_canonical(d, sign);
                assert!(!canonical_y(&encoding));
                let mut want = [0u8; 32];
                want[0] = d;
                want[31] = sign;
                assert_eq!(reduce_y(&encoding), want, "y = p + {d}, sign {sign}");
                // upstream curve25519-dalek reduces y itself: the same point, or none, either way
                let decoded = decode_zip215(&encoding);
                assert_eq!(decoded, CompressedEdwardsY(encoding).decompress(), "y = p + {d}, sign {sign}");
                decodable += usize::from(decoded.is_some());
            }
        }
        assert_eq!(decodable, 24, "12 of the 19 non-canonical y are on the curve, each with both signs");
    }

    #[test]
    fn a_canonical_encoding_is_left_as_given() {
        let two_b = EdwardsPoint::mul_base(&Scalar::from(2u8)).compress().to_bytes();
        for encoding in [[0u8; 32], minus_one(0), minus_one(0x80), two_b] {
            assert!(canonical_y(&encoding));
            assert_eq!(reduce_y(&encoding), encoding);
        }
    }

    /// Strict decoding refuses a non-canonical encoding of a point not of small order (`y = p + 3`), for its encoding
    /// alone, and takes the canonical one (`y = 3`).
    #[test]
    fn strict_decoding_refuses_a_non_canonical_large_order_point() {
        let encoding = non_canonical(3, 0);
        let point = decode_zip215(&encoding).unwrap();
        assert!(!point.is_small_order());
        assert_eq!(strict_point(&encoding), None);
        let mut canonical = [0u8; 32];
        canonical[0] = 3;
        assert_eq!(strict_point(&canonical), Some(point));
    }

    /// `x = 0` with the sign bit set: upstream takes it as `x = 0` (zero negated), for `y = 1` (the identity) and
    /// `y = -1`, canonical or not.
    #[test]
    fn x_zero_with_the_sign_bit_set_decodes() {
        let mut one_signed = [0u8; 32];
        one_signed[0] = 1;
        one_signed[31] = 0x80;
        let identity = EdwardsPoint::identity();
        assert_eq!(decode_zip215(&one_signed), Some(identity));
        assert_eq!(decode_zip215(&non_canonical(1, 0x80)), Some(identity), "y = p + 1");
        let order_two = decode_zip215(&minus_one(0)).unwrap();
        assert!(order_two != identity && order_two.mul_by_cofactor() == identity);
        assert_eq!(decode_zip215(&minus_one(0x80)), Some(order_two), "y = -1 with the sign bit");
    }
}

#[cfg(all(test, feature = "sign"))]
mod zero_nonce {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "tests")]

    use curve25519_dalek::constants::ED25519_BASEPOINT_COMPRESSED;
    use curve25519_dalek::scalar::Scalar;

    use super::{NonceHash, SigningKey, sign_expanded, verify};
    use crate::util::sha512;
    use crate::util::zero_nonce::{REFUSAL, one, order, zero};

    /// A nonce hash that reduces to zero mod L (zero, or L itself) is refused, exactly, by Ed25519's signer and by the
    /// expanded signer Ed25519-BIP32 and the KES leaves share. The refusal comes before anything is multiplied: the
    /// check follows the nonce's reduction and precedes `[s]B` and `[r]B` in `sign_expanded`.
    #[test]
    fn a_nonce_reducing_to_zero_is_refused_typed_by_every_ed25519_signer() {
        let key = SigningKey::from_bytes(&[9; 32]).unwrap();
        let hashes: [NonceHash; 2] = [zero, order];
        for hash in hashes {
            assert_eq!(key.sign_with(hash, b"a nonce of zero"), Err(REFUSAL));
            assert_eq!(sign_expanded(hash, &Scalar::ONE, &[7; 32], b"a nonce of zero"), Err(REFUSAL));
        }
    }

    /// Only zero is refused: a nonce of one signs, its `R` the base point, and the signature verifies.
    #[test]
    fn a_nonce_of_one_signs_and_verifies() {
        let key = SigningKey::from_bytes(&[9; 32]).unwrap();
        let signature = key.sign_with(one, b"m").unwrap();
        assert_eq!(signature.as_bytes()[..32], ED25519_BASEPOINT_COMPRESSED.to_bytes());
        assert!(verify(&key.verifying_key(), b"m", &signature));
    }

    /// With SHA-512, the seam is the public signer, byte for byte.
    #[test]
    fn the_seam_with_sha512_is_the_signer() {
        let key = SigningKey::from_bytes(&[9; 32]).unwrap();
        assert_eq!(key.sign_with(sha512, b"m"), key.sign(b"m"));
    }
}
