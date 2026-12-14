//! BIP-340 Schnorr and dilf4s tagged Schnorr over secp256k1 (`signing.md` section 1.4).
//!
//! Two distinct types sharing key encodings; they differ only in the message they sign (`signing.md` section 1.4):
//!
//! - [`bip340`] signs exactly 32 bytes (`&[u8; 32]`), byte-compatible with Bitcoin, Nostr and wallets;
//! - [`tagged`] signs `taggedHash_SHA256("dilf4s/sig/bip340/v1", message)` of a message of any length.
//!
//! Written on k256's group arithmetic: BIP-340's decoding rules (`r < p`, `s < n`, `s = 0` allowed) are applied here,
//! and malformed signature fields verify `false` rather than failing.

use k256::elliptic_curve::Group;
use k256::elliptic_curve::PrimeField as _;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::{AffineCoordinates as _, DecompactPoint as _};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, U256};

use crate::error::{CryptoError, CryptoKeyReason, CryptoSubject, SigningScheme};
use crate::util::{SECP256K1_P, be_less_than, exact, halves, invalid_key, tagged_sha256};

/// The dilf4s tag for [`tagged`] signatures.
pub const TAG: &str = "dilf4s/sig/bip340/v1";

/// A 32-byte x-only key that lifts to a curve point (with even `y`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct XOnly {
    x: [u8; 32],
    point: AffinePoint,
}

impl XOnly {
    /// A `scheme`'s verifying key: 32 bytes (`InvalidEncoding`), whose `x` lifts to a curve point (`NotAPoint`).
    fn decode(scheme: SigningScheme, bytes: &[u8]) -> Result<Self, CryptoError> {
        let x: [u8; 32] = exact(CryptoSubject::VerifyingKey { scheme }, bytes)?;
        let point: Option<AffinePoint> = AffinePoint::decompact(&FieldBytes::from(x)).into();
        point.map(|point| Self { x, point }).ok_or_else(|| invalid_key(CryptoKeyReason::NotAPoint { scheme }))
    }
}

fn challenge(r: &[u8; 32], px: &[u8; 32], message: &[u8]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(tagged_sha256(b"BIP0340/challenge", &[r, px, message])))
}

/// BIP-340 `Verify(pk, m, sig)`.
fn verify_raw(key: &XOnly, message: &[u8], signature: &[u8; 64]) -> bool {
    let (r, s) = halves(signature);
    if !be_less_than(&r, &SECP256K1_P) {
        return false;
    }
    let Some(s) = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(s))) else {
        return false;
    };
    let e = challenge(&r, &key.x, message);
    let big_r = <ProjectivePoint as Group>::generator() * s - ProjectivePoint::from(key.point) * e;
    if bool::from(big_r.is_identity()) {
        return false;
    }
    let big_r = big_r.to_affine();
    let x: [u8; 32] = big_r.x().into();
    !bool::from(big_r.y_is_odd()) && x == r
}

macro_rules! schnorr_scheme {
    ($label:literal, $scheme:ident, $message:ty, $prepare:path) => {
        use crate::error::{CryptoError, CryptoSubject, SigningScheme};
        use crate::util::exact;

        /// The scheme, as an error names it.
        const SCHEME: SigningScheme = SigningScheme::$scheme;

        /// Verifying key length (x-only).
        pub const VERIFYING_KEY_LENGTH: usize = 32;
        /// Signature length (`R.x || s`).
        pub const SIGNATURE_LENGTH: usize = 64;
        /// Secret key length (big-endian scalar).
        pub const SIGNING_KEY_LENGTH: usize = 32;

        /// An x-only verifying key.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct VerifyingKey(super::XOnly);

        impl VerifyingKey {
            /// Decodes 32 bytes: a wrong length is `InvalidEncoding`, an `x` with no curve point `InvalidKey`.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
                super::XOnly::decode(SCHEME, bytes).map(Self)
            }

            /// The x-only encoding.
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0.x
            }
        }

        /// A 64-byte signature `R.x || s`. Only the length is checked: out-of-range fields verify `false`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct Signature([u8; 64]);

        impl Signature {
            /// Decodes 64 bytes.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
                exact(CryptoSubject::Signature { scheme: SCHEME }, bytes).map(Self)
            }

            /// The encoding.
            pub const fn as_bytes(&self) -> &[u8; 64] {
                &self.0
            }
        }

        /// Verification.
        pub fn verify(key: &VerifyingKey, message: &$message, signature: &Signature) -> bool {
            super::verify_raw(&key.0, &$prepare(message), &signature.0)
        }

        #[cfg(feature = "sign")]
        mod signing {
            use core::fmt;

            use zeroize::{Zeroize, ZeroizeOnDrop};

            use super::{SCHEME, Signature, VerifyingKey};
            use crate::error::{CryptoError, CryptoSubject};
            use crate::util::exact;

            /// A secret scalar in `[1, n)`.
            #[derive(Clone, Zeroize, ZeroizeOnDrop)]
            pub struct SigningKey {
                bytes: [u8; 32],
            }

            impl SigningKey {
                /// Decodes 32 big-endian bytes: a wrong length is `InvalidEncoding`, a scalar outside `[1, n)`
                /// `InvalidKey`.
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
                    let bytes: [u8; 32] = exact(CryptoSubject::SigningKey { scheme: SCHEME }, bytes)?;
                    let key = Self { bytes };
                    super::super::secret_scalar(SCHEME, &key.bytes).map(|_| key)
                }

                /// The big-endian scalar, exactly as given (not negated for an odd `y`).
                pub const fn as_bytes(&self) -> &[u8; 32] {
                    &self.bytes
                }

                /// The x-only public key.
                pub fn verifying_key(&self) -> Result<VerifyingKey, CryptoError> {
                    super::super::x_only(SCHEME, &self.bytes).map(VerifyingKey)
                }

                /// BIP-340 signing with explicit 32-byte auxiliary randomness (fresh per signature in production).
                pub fn sign(&self, message: &$message, aux: &[u8; 32]) -> Result<Signature, CryptoError> {
                    super::super::sign_raw(SCHEME, &self.bytes, &$prepare(message), aux).map(Signature)
                }

                /// Signing with auxiliary randomness drawn from `rng`: a generator that fails is `Randomness`.
                pub fn sign_with_rng<R: rand_core::CryptoRng + rand_core::RngCore + ?Sized>(
                    &self,
                    message: &$message,
                    rng: &mut R,
                ) -> Result<Signature, crate::error::RngError<CryptoError>> {
                    let mut aux = zeroize::Zeroizing::new([0u8; 32]);
                    rng.try_fill_bytes(&mut *aux).map_err(crate::error::RngError::Randomness)?;
                    Ok(self.sign(message, &aux)?)
                }
            }

            impl fmt::Debug for SigningKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!($label, " SigningKey(<redacted>)"))
                }
            }

            impl PartialEq for SigningKey {
                fn eq(&self, other: &Self) -> bool {
                    use subtle::ConstantTimeEq as _;
                    self.bytes.ct_eq(&other.bytes).into()
                }
            }

            impl Eq for SigningKey {}

            /// Seed derivation (`signing.md` section 1.7): the big-endian scalar, which must lie in `[1, n)`.
            pub fn from_seed(seed: &[u8]) -> Result<(SigningKey, VerifyingKey), CryptoError> {
                let sk = SigningKey::from_bytes(seed)?;
                let vk = sk.verifying_key()?;
                Ok((sk, vk))
            }
        }

        #[cfg(feature = "sign")]
        pub use signing::{SigningKey, from_seed};
    };
}

fn exact_message(message: &[u8; 32]) -> [u8; 32] {
    *message
}

/// `taggedHash_SHA256("dilf4s/sig/bip340/v1", message)`.
pub fn tagged_digest(message: &[u8]) -> [u8; 32] {
    tagged_sha256(TAG.as_bytes(), &[message])
}

/// Standard BIP-340 over exactly 32 bytes.
pub mod bip340 {
    schnorr_scheme!("BIP-340", Bip340, [u8; 32], crate::schnorr::exact_message);

    /// Verification over raw encodings: the key's, the 32-byte message's and the signature's widths, then the key,
    /// then the signature ([`crate::scheme::Scheme::verify_bytes`]).
    pub fn verify_bytes(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
        <crate::scheme::Bip340 as crate::scheme::Scheme>::verify_bytes(key, message, signature)
    }
}

/// dilf4s tagged Schnorr: BIP-340 over [`tagged_digest`] of a message of any length.
pub mod tagged {
    schnorr_scheme!("secp256k1-tagged-Schnorr", Secp256k1TaggedSchnorr, [u8], crate::schnorr::tagged_digest);

    /// Verification over raw encodings: the key's and the signature's widths, then the key, then the signature
    /// ([`crate::scheme::Scheme::verify_bytes`]).
    pub fn verify_bytes(key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
        <crate::scheme::TaggedSchnorr as crate::scheme::Scheme>::verify_bytes(key, message, signature)
    }
}

/// A `scheme`'s secret scalar, which must lie in `[1, n)`.
#[cfg(feature = "sign")]
fn secret_scalar(scheme: SigningScheme, bytes: &[u8; 32]) -> Result<k256::NonZeroScalar, CryptoError> {
    Option::from(k256::NonZeroScalar::from_repr(FieldBytes::from(*bytes)))
        .ok_or_else(|| invalid_key(CryptoKeyReason::ScalarRange { scheme }))
}

#[cfg(feature = "sign")]
fn x_only(scheme: SigningScheme, secret: &[u8; 32]) -> Result<XOnly, CryptoError> {
    let d = secret_scalar(scheme, secret)?;
    let point = (<ProjectivePoint as Group>::generator() * *d).to_affine();
    let x: [u8; 32] = point.x().into();
    // the even-y lift of x
    XOnly::decode(scheme, &x)
}

/// BIP-340 `Sign(sk, m, a)`.
#[cfg(feature = "sign")]
fn sign_raw(scheme: SigningScheme, secret: &[u8; 32], message: &[u8], aux: &[u8; 32]) -> Result<[u8; 64], CryptoError> {
    use k256::elliptic_curve::subtle::ConditionallySelectable as _;
    use zeroize::Zeroizing;

    let d0 = secret_scalar(scheme, secret)?;
    let p = (<ProjectivePoint as Group>::generator() * *d0).to_affine();
    let d = Zeroizing::new(Scalar::conditional_select(&d0, &-*d0, p.y_is_odd()));
    let px: [u8; 32] = p.x().into();
    let mut t = Zeroizing::new(tagged_sha256(b"BIP0340/aux", &[aux]));
    let d_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(d.to_repr().into());
    for (a, b) in t.iter_mut().zip(d_bytes.iter()) {
        *a ^= b;
    }
    let rand = Zeroizing::new(tagged_sha256(b"BIP0340/nonce", &[&*t, &px, message]));
    let k0 = Zeroizing::new(<Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*rand)));
    if bool::from(k0.is_zero()) {
        return Err(invalid_key(CryptoKeyReason::ZeroNonce));
    }
    let big_r = (<ProjectivePoint as Group>::generator() * *k0).to_affine();
    let k = Zeroizing::new(Scalar::conditional_select(&k0, &-*k0, big_r.y_is_odd()));
    let rx: [u8; 32] = big_r.x().into();
    let e = challenge(&rx, &px, message);
    let s: [u8; 32] = (*k + e * *d).to_repr().into();
    Ok(crate::util::join(&rx, &s))
}
