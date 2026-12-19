//! Verifiable random functions over edwards25519 with SHA-512 (`vrf.md`): three suites, distinct types, none
//! accepting another's proofs.
//!
//! | Suite | Spec | Secret key |
//! |---|---|---|
//! | [`Tai`] | RFC 9381 ECVRF-EDWARDS25519-SHA512-TAI | 32-byte seed |
//! | [`Ell2`] | RFC 9381 ECVRF-EDWARDS25519-SHA512-ELL2 | 32-byte seed |
//! | [`Draft03`] | draft-irtf-cfrg-vrf-03 ECVRF-ED25519-SHA512-Elligator2, as Cardano's libsodium | 64-byte `seed \|\| pk` |
//!
//! Verification returns `beta` or a [`VrfError`]: [`VrfError::Malformed`] for wrong lengths, a rejection kind for
//! everything else. `beta` is only ever returned by proving or by a successful verification.

use core::fmt;
use core::marker::PhantomData;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;

use crate::error::{VrfError, VrfHashToCurveReason, VrfSubject};
use crate::util::{ED25519_L, ED25519_X_ZERO_YS, canonical_y, le_less_than, sha512};

/// Proof length (`Gamma (32) || c (16) || s (32)`).
pub const PROOF_LENGTH: usize = 80;
/// Output (`beta`) length.
pub const OUTPUT_LENGTH: usize = 64;
/// Verifying key length.
pub const VERIFYING_KEY_LENGTH: usize = 32;

/// The three suites, chosen at run time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuiteId {
    /// [`Tai`].
    Tai,
    /// [`Ell2`].
    Ell2,
    /// [`Draft03`].
    Draft03,
}

impl SuiteId {
    /// Every suite.
    pub const ALL: [Self; 3] = [Self::Tai, Self::Ell2, Self::Draft03];

    /// The suite's name, as `vrf_v3.json` spells it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tai => "ECVRF-EDWARDS25519-SHA512-TAI",
            Self::Ell2 => "ECVRF-EDWARDS25519-SHA512-ELL2",
            Self::Draft03 => "ECVRF-ED25519-SHA512-Elligator2 (draft-03)",
        }
    }

    /// The suite with this name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The `suite_string` octet.
    pub const fn suite_byte(self) -> u8 {
        match self {
            Self::Tai => 0x03,
            Self::Ell2 | Self::Draft03 => 0x04,
        }
    }

    /// The secret key length.
    pub const fn signing_key_length(self) -> usize {
        match self {
            Self::Tai | Self::Ell2 => 32,
            Self::Draft03 => 64,
        }
    }

    /// Verification over raw encodings, returning `beta`.
    pub fn verify_bytes(self, key: &[u8], alpha: &[u8], proof: &[u8]) -> Result<[u8; 64], VrfError> {
        verify_raw(self, key, alpha, proof)
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A VRF suite (a type-level [`SuiteId`]).
pub trait Suite: sealed::Sealed {
    /// The suite.
    const ID: SuiteId;
}

macro_rules! suite {
    ($(#[$doc:meta])* $ty:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $ty {}
        impl sealed::Sealed for $ty {}
        impl Suite for $ty {
            const ID: SuiteId = SuiteId::$ty;
        }
    };
}

suite!(
    /// ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381, suite `03`).
    Tai
);
suite!(
    /// ECVRF-EDWARDS25519-SHA512-ELL2 (RFC 9381, suite `04`).
    Ell2
);
suite!(
    /// ECVRF-ED25519-SHA512-Elligator2 of draft-irtf-cfrg-vrf-03, as Cardano's libsodium (`crypto_vrf_ietfdraft03`).
    Draft03
);

/// A verifying key of suite `S`: it decodes under the suite's rules and is not of small order.
pub struct VerifyingKey<S: Suite> {
    bytes: [u8; 32],
    point: EdwardsPoint,
    suite: PhantomData<S>,
}

impl<S: Suite> VerifyingKey<S> {
    /// Decodes 32 bytes: a wrong length is `Malformed`; then `InvalidPublicKey` or `SmallOrderPublicKey`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VrfError> {
        let (bytes, point) = decode_key(S::ID, bytes)?;
        Ok(Self { bytes, point, suite: PhantomData })
    }

    /// The encoding, as given.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl<S: Suite> Clone for VerifyingKey<S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Suite> Copy for VerifyingKey<S> {}
impl<S: Suite> PartialEq for VerifyingKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl<S: Suite> Eq for VerifyingKey<S> {}
impl<S: Suite> fmt::Debug for VerifyingKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey<{}>({:02x?})", S::ID.name(), self.bytes)
    }
}

/// An 80-byte proof `Gamma || c || s`; its fields are checked only by verification.
pub struct Proof<S: Suite> {
    bytes: [u8; 80],
    suite: PhantomData<S>,
}

impl<S: Suite> Proof<S> {
    /// Decodes 80 bytes; a wrong length is `Malformed`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VrfError> {
        Ok(Self { bytes: proof_bytes(bytes)?, suite: PhantomData })
    }

    /// The encoding.
    pub const fn as_bytes(&self) -> &[u8; 80] {
        &self.bytes
    }
}

impl<S: Suite> Clone for Proof<S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Suite> Copy for Proof<S> {}
impl<S: Suite> PartialEq for Proof<S> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl<S: Suite> Eq for Proof<S> {}
impl<S: Suite> fmt::Debug for Proof<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Proof<{}>({:02x?})", S::ID.name(), self.bytes)
    }
}

/// The 64-byte VRF output `beta`, from proving or a successful verification only.
pub struct Output<S: Suite> {
    bytes: [u8; 64],
    suite: PhantomData<S>,
}

impl<S: Suite> Output<S> {
    /// The output bytes.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.bytes
    }
}

impl<S: Suite> Clone for Output<S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Suite> Copy for Output<S> {}
impl<S: Suite> PartialEq for Output<S> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl<S: Suite> Eq for Output<S> {}
impl<S: Suite> fmt::Debug for Output<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Output<{}>({:02x?})", S::ID.name(), self.bytes)
    }
}

/// Verification: `beta`, or why the proof is rejected.
pub fn verify<S: Suite>(key: &VerifyingKey<S>, alpha: &[u8], proof: &Proof<S>) -> Result<Output<S>, VrfError> {
    verify_decoded(S::ID, &key.bytes, &key.point, alpha, &proof.bytes).map(|bytes| Output { bytes, suite: PhantomData })
}

/// Verification over raw encodings: the proof length, then the key length, are checked first (`Malformed`); every
/// later failure is a rejection.
pub fn verify_bytes<S: Suite>(key: &[u8], alpha: &[u8], proof: &[u8]) -> Result<Output<S>, VrfError> {
    verify_raw(S::ID, key, alpha, proof).map(|bytes| Output { bytes, suite: PhantomData })
}

/// `Malformed`: `subject` is `actual` bytes where the suite's is `expected`.
pub(crate) fn malformed(subject: VrfSubject, expected: usize, actual: usize) -> VrfError {
    VrfError::Malformed { subject, expected: width(expected), actual: width(actual) }
}

/// A length as an error holds it.
fn width(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn proof_bytes(bytes: &[u8]) -> Result<[u8; 80], VrfError> {
    <[u8; 80]>::try_from(bytes).map_err(|_| malformed(VrfSubject::Proof, PROOF_LENGTH, bytes.len()))
}

fn decode_key(suite: SuiteId, bytes: &[u8]) -> Result<([u8; 32], EdwardsPoint), VrfError> {
    let bytes: [u8; 32] =
        bytes.try_into().map_err(|_| malformed(VrfSubject::PublicKey, VERIFYING_KEY_LENGTH, bytes.len()))?;
    let point = decode(suite, &bytes).ok_or(VrfError::InvalidPublicKey)?;
    if point.is_small_order() {
        return Err(VrfError::SmallOrderPublicKey);
    }
    Ok((bytes, point))
}

fn verify_raw(suite: SuiteId, key: &[u8], alpha: &[u8], proof: &[u8]) -> Result<[u8; 64], VrfError> {
    let proof = proof_bytes(proof)?;
    let (key_bytes, y) = decode_key(suite, key)?;
    verify_decoded(suite, &key_bytes, &y, alpha, &proof)
}

/// The suite's point decoding: strict RFC 8032 for RFC 9381; canonical `y` with negative zero allowed for draft-03.
pub(crate) fn decode(suite: SuiteId, bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    match suite {
        SuiteId::Tai | SuiteId::Ell2 => decode_strict(bytes),
        SuiteId::Draft03 => decode_draft03(bytes),
    }
}

/// RFC 8032 section 5.1.3: canonical `y` and no negative zero, that is, the re-encoding equals the input. Checked on
/// the encoding, without re-encoding, which would cost a field inversion: given `y < p`, the decoded point re-encodes
/// to its input unless `x = 0` (where the sign bit cannot survive), and `x = 0` exactly at `y = 1` and `y = -1`.
fn decode_strict(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    let sign = bytes.last().is_some_and(|b| b & 0x80 != 0);
    let mut y = *bytes;
    if let Some(last) = y.last_mut() {
        *last &= 0x7f;
    }
    if sign && ED25519_X_ZERO_YS.contains(&y) { None } else { decode_draft03(bytes) }
}

/// libsodium's `ge25519_frombytes` with a canonicity check: `y < p`; `x = 0` with the sign bit decodes to the
/// positive point.
fn decode_draft03(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    if canonical_y(bytes) { CompressedEdwardsY(*bytes).decompress() } else { None }
}

fn encode(p: &EdwardsPoint) -> [u8; 32] {
    p.compress().to_bytes()
}

/// `c` (16 bytes) as a scalar (it is below 2^128, so canonical).
fn scalar16(c: &[u8; 16]) -> Scalar {
    let mut wide = [0u8; 32];
    for (w, b) in wide.iter_mut().zip(c) {
        *w = *b;
    }
    Scalar::from_bytes_mod_order(wide)
}

fn hash_to_curve(suite: SuiteId, pk: &[u8; 32], alpha: &[u8]) -> Result<EdwardsPoint, VrfError> {
    match suite {
        SuiteId::Tai => hash_to_curve_tai(pk, alpha),
        SuiteId::Ell2 => hash_to_curve_ell2(pk, alpha),
        SuiteId::Draft03 => Ok(hash_to_curve_draft03(pk, alpha)),
    }
}

/// RFC 9381 section 5.4.1.1: the first `ctr` whose `SHA-512(03 || 01 || Y || alpha || ctr || 00)[0:32]` strictly
/// decodes, times the cofactor. The prefix up to `alpha` is hashed once and its state copied for each counter: a
/// caller can choose an `alpha` whose first counters fail, which must not make it hashed again for each of them.
fn hash_to_curve_tai(pk: &[u8; 32], alpha: &[u8]) -> Result<EdwardsPoint, VrfError> {
    use sha2::Digest;
    let prefix = sha2::Sha512::new().chain_update([0x03, 0x01]).chain_update(pk).chain_update(alpha);
    (0u8..=255)
        .find_map(|ctr| {
            let h: [u8; 64] = prefix.clone().chain_update([ctr, 0x00]).finalize().into();
            let (candidate, _) = h.split_first_chunk::<32>()?;
            decode_strict(candidate)
        })
        .map(|p| p.mul_by_cofactor())
        .ok_or(VrfError::HashToCurveFailed { reason: VrfHashToCurveReason::CountersExhausted })
}

/// The ELL2 hash-to-curve DST: `"ECVRF_" || h2c_suite_ID_string || suite_string`.
const ELL2_DST: &[u8] = b"ECVRF_edwards25519_XMD:SHA-512_ELL2_NU_\x04";

/// RFC 9381 section 5.4.1.2: `encode_to_curve(Y || alpha)` of RFC 9380's `edwards25519_XMD:SHA-512_ELL2_NU_`. The
/// suite's DST is never empty, so `expand_message_xmd` never refuses it; the refusal would be `HashToCurveFailed`, as
/// the reference reports it.
fn hash_to_curve_ell2(pk: &[u8; 32], alpha: &[u8]) -> Result<EdwardsPoint, VrfError> {
    field::encode_to_curve_ell2(&[pk, alpha], ELL2_DST)
        .ok_or(VrfError::HashToCurveFailed { reason: VrfHashToCurveReason::Elligator2NoPoint })
}

/// draft-03 (libsodium): `r = SHA-512(04 || 01 || Y || alpha)[0:32]` with bit 255 cleared, then Elligator 2.
fn hash_to_curve_draft03(pk: &[u8; 32], alpha: &[u8]) -> EdwardsPoint {
    let h = sha512(&[&[0x04, 0x01], pk, alpha]);
    let mut r = [0u8; 32];
    for (o, b) in r.iter_mut().zip(h.iter()) {
        *o = *b;
    }
    if let Some(last) = r.last_mut() {
        *last &= 0x7f;
    }
    field::from_uniform(&r)
}

fn challenge(suite: SuiteId, pk: &[u8; 32], h: &[u8; 32], gamma: &[u8; 32], u: &[u8; 32], v: &[u8; 32]) -> [u8; 16] {
    let digest = match suite {
        SuiteId::Tai | SuiteId::Ell2 => sha512(&[&[suite.suite_byte(), 0x02], pk, h, gamma, u, v, &[0x00]]),
        SuiteId::Draft03 => sha512(&[&[0x04, 0x02], h, gamma, u, v]),
    };
    let mut c = [0u8; 16];
    for (o, b) in c.iter_mut().zip(digest.iter()) {
        *o = *b;
    }
    c
}

/// `U = s B - c Y` (and `V = s H - c Gamma`) as each suite's reference evaluates it: literally for RFC 9381,
/// `(-c mod L) P + s Q` for draft-03 (they differ on mixed-order points).
///
/// Every input is public, so this runs in variable time. Each multiplication computes the exact integer multiple of
/// its canonical scalar, torsion components included: `s Q - c P` is `s Q + c (-P)`.
fn equation(suite: SuiteId, p: &EdwardsPoint, q: &EdwardsPoint, c: &Scalar, s: &Scalar) -> EdwardsPoint {
    match suite {
        SuiteId::Tai | SuiteId::Ell2 => lincomb(s, q, c, &-p),
        SuiteId::Draft03 => lincomb(&(Scalar::ZERO - c), p, s, q),
    }
}

/// [`equation`] with `Q = B`, as one double-base multiplication. In the SP1 guest, whose patch runs it on the `ED_ADD`
/// precompile, it costs about 640,000 fewer cycles than the multiscalar multiplication [`lincomb`] uses natively
/// (`lang/rust/zk/README.md`). Natively it costs no more: about 34 µs against 36 µs with RFC 9381's 128-bit `c`, the
/// same 35 µs with draft-03's full-width `-c`.
fn equation_base(suite: SuiteId, p: &EdwardsPoint, c: &Scalar, s: &Scalar) -> EdwardsPoint {
    match suite {
        SuiteId::Tai | SuiteId::Ell2 => EdwardsPoint::vartime_double_scalar_mul_basepoint(c, &-p, s),
        SuiteId::Draft03 => EdwardsPoint::vartime_double_scalar_mul_basepoint(&(Scalar::ZERO - c), p, s),
    }
}

/// `a A + b B`, natively as one multiscalar multiplication, which shares its doublings: about 35 µs, where two
/// separate (constant-time) multiplications take about 68 µs.
#[cfg(not(all(target_os = "zkvm", target_vendor = "succinct")))]
fn lincomb(a: &Scalar, pa: &EdwardsPoint, b: &Scalar, pb: &EdwardsPoint) -> EdwardsPoint {
    use curve25519_dalek::traits::VartimeMultiscalarMul as _;
    EdwardsPoint::vartime_multiscalar_mul([a, b], [pa, pb])
}

/// `a A + b B` in the SP1 guest, as two variable-base multiplications: SP1's patch runs these on the `ED_ADD`
/// precompile but leaves the multiscalar multiplication in software, so they cost about 640,000 fewer cycles
/// (`lang/rust/zk/README.md`).
#[cfg(all(target_os = "zkvm", target_vendor = "succinct"))]
fn lincomb(a: &Scalar, pa: &EdwardsPoint, b: &Scalar, pb: &EdwardsPoint) -> EdwardsPoint {
    pa * a + pb * b
}

fn output(suite: SuiteId, gamma: &EdwardsPoint) -> [u8; 64] {
    let g8 = encode(&gamma.mul_by_cofactor());
    match suite {
        SuiteId::Tai | SuiteId::Ell2 => sha512(&[&[suite.suite_byte(), 0x03], &g8, &[0x00]]),
        SuiteId::Draft03 => sha512(&[&[0x04, 0x03], &g8]),
    }
}

/// Splits a proof into `Gamma`, `c` and `s`.
fn split_proof(proof: &[u8; 80]) -> ([u8; 32], [u8; 16], [u8; 32]) {
    let (g, rest) = proof.split_at(32);
    let (c, s) = rest.split_at(16);
    let (mut gb, mut cb, mut sb) = ([0u8; 32], [0u8; 16], [0u8; 32]);
    gb.copy_from_slice(g);
    cb.copy_from_slice(c);
    sb.copy_from_slice(s);
    (gb, cb, sb)
}

fn verify_decoded(
    suite: SuiteId,
    key: &[u8; 32],
    y: &EdwardsPoint,
    alpha: &[u8],
    proof: &[u8; 80],
) -> Result<[u8; 64], VrfError> {
    let (gb, cb, sb) = split_proof(proof);
    let gamma = decode(suite, &gb).ok_or(VrfError::InvalidGamma)?;
    if !le_less_than(&sb, &ED25519_L) {
        return Err(VrfError::NonCanonicalScalar);
    }
    let s = Scalar::from_bytes_mod_order(sb);
    let c = scalar16(&cb);
    // `Y`'s encoding is `key`: a key decodes, under either rule, to a point that re-encodes to it unless `x = 0`, and
    // those points (the identity and the point of order 2) are of small order, which decoding the key refused
    let h = hash_to_curve(suite, key, alpha)?;
    let u = equation_base(suite, y, &c, &s);
    let v = equation(suite, &gamma, &h, &c, &s);
    if challenge(suite, key, &encode(&h), &gb, &encode(&u), &encode(&v)) != cb {
        return Err(VrfError::ChallengeMismatch);
    }
    Ok(output(suite, &gamma))
}

mod field;

/// Intermediate steps, exposed for the libsodium oracle corpus's helper rows. Not a stable API.
#[doc(hidden)]
pub mod internals {
    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::Scalar;

    use super::SuiteId;

    /// draft-03 decoding: the point's re-encoding, and whether it is of small order.
    pub fn decode_draft03(bytes: &[u8; 32]) -> Option<([u8; 32], bool)> {
        super::decode_draft03(bytes).map(|p| (p.compress().to_bytes(), p.is_small_order()))
    }

    /// libsodium's `ge25519_from_uniform`, re-encoded.
    pub fn from_uniform_draft03(input: &[u8; 32]) -> [u8; 32] {
        super::field::from_uniform(input).compress().to_bytes()
    }

    /// draft-03's `(-c mod L) P + s Q` on two draft-03 encodings, re-encoded; `None` if either does not decode.
    pub fn equation_draft03(p: &[u8; 32], q: &[u8; 32], c: &[u8; 16], s: &[u8; 32]) -> Option<[u8; 32]> {
        let (p, q) = (super::decode_draft03(p)?, super::decode_draft03(q)?);
        let s = Scalar::from_bytes_mod_order(*s);
        Some(super::equation(SuiteId::Draft03, &p, &q, &super::scalar16(c), &s).compress().to_bytes())
    }

    /// The full draft-03 pipeline on raw inputs: `H || U || V || c || beta`, or `None` where verification would stop
    /// before computing them (the challenge is not compared).
    pub fn pipeline_draft03(pk: &[u8; 32], proof: &[u8; 80], alpha: &[u8]) -> Option<alloc::vec::Vec<u8>> {
        let suite = SuiteId::Draft03;
        let y = super::decode_draft03(pk).filter(|p| !p.is_small_order())?;
        let (gb, cb, sb) = super::split_proof(proof);
        let gamma = super::decode_draft03(&gb)?;
        if !crate::util::le_less_than(&sb, &crate::util::ED25519_L) {
            return None;
        }
        let s = Scalar::from_bytes_mod_order(sb);
        let c = super::scalar16(&cb);
        let h: EdwardsPoint = super::hash_to_curve_draft03(pk, alpha);
        let u = super::equation_base(suite, &y, &c, &s);
        let v = super::equation(suite, &gamma, &h, &c, &s);
        let (hb, ub, vb) = (super::encode(&h), super::encode(&u), super::encode(&v));
        let challenge = super::challenge(suite, pk, &hb, &gb, &ub, &vb);
        Some(crate::util::concat(&[&hb, &ub, &vb, &challenge, &super::output(suite, &gamma)]))
    }

    /// RFC 9381 ELL2's hash-to-curve (`encode_to_curve(Y || alpha)`), re-encoded.
    pub fn hash_to_curve_ell2(pk: &[u8; 32], alpha: &[u8]) -> Result<[u8; 32], super::VrfError> {
        super::hash_to_curve_ell2(pk, alpha).map(|p| p.compress().to_bytes())
    }

    /// draft-03's hash-to-curve, re-encoded.
    pub fn hash_to_curve_draft03(pk: &[u8; 32], alpha: &[u8]) -> [u8; 32] {
        super::hash_to_curve_draft03(pk, alpha).compress().to_bytes()
    }

    /// RFC 9380 `encode_to_curve` with `edwards25519_XMD:SHA-512_ELL2_NU_`, re-encoded; `None` for an empty DST. A
    /// DST over 255 bytes is first hashed (section 5.3.3), as the core's `expand_message_xmd` does.
    pub fn encode_to_curve_ell2(message: &[u8], dst: &[u8]) -> Option<[u8; 32]> {
        super::field::encode_to_curve_ell2(&[message], dst).map(|p| p.compress().to_bytes())
    }
}

/// For a host binding, which builds `sign`: a verifier-only build (the SP1 guest) verifies with
/// [`SuiteId::verify_bytes`], which measures the same widths itself, and so is built without it.
#[cfg(feature = "sign")]
impl SuiteId {
    /// The key's and the proof's lengths measured as [`Self::verify_bytes`] measures them first, the proof's then the
    /// key's (`Malformed`), so a caller holding buffers it would copy can refuse them uncopied. The alpha has any
    /// length.
    pub fn measure(self, key: usize, proof: usize) -> Result<(), VrfError> {
        if proof != PROOF_LENGTH {
            return Err(malformed(VrfSubject::Proof, PROOF_LENGTH, proof));
        }
        if key != VERIFYING_KEY_LENGTH {
            return Err(malformed(VrfSubject::PublicKey, VERIFYING_KEY_LENGTH, key));
        }
        Ok(())
    }
}

#[cfg(feature = "sign")]
pub use signing::{SigningKey, from_seed};

#[cfg(feature = "sign")]
mod signing {
    use core::fmt;
    use core::marker::PhantomData;

    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::Scalar;
    use subtle::ConstantTimeEq as _;
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    use super::{Output, Proof, Suite, SuiteId, VerifyingKey, challenge, encode, hash_to_curve, output};
    use crate::ed25519::{NonceHash, expand};
    use crate::error::{VrfError, VrfSubject};
    use crate::util::sha512;

    /// A VRF secret key: the 32-byte seed (with the seed's public key stored after it for draft-03, as libsodium).
    #[derive(Zeroize, ZeroizeOnDrop)]
    pub struct SigningKey<S: Suite> {
        seed: [u8; 32],
        #[zeroize(skip)]
        public: [u8; 32],
        #[zeroize(skip)]
        suite: PhantomData<S>,
    }

    fn public_of(seed: &[u8; 32]) -> [u8; 32] {
        let (x, _) = expand(seed);
        EdwardsPoint::mul_base(&x).compress().to_bytes()
    }

    impl<S: Suite> SigningKey<S> {
        /// Decodes the suite's secret key: 32 bytes for RFC 9381; `seed || pk` (64) for draft-03, whose `pk` must be
        /// the seed's (`KeyMismatch`). A wrong length is `Malformed`.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self, VrfError> {
            let length = S::ID.signing_key_length();
            if bytes.len() != length {
                return Err(super::malformed(VrfSubject::SigningKey, length, bytes.len()));
            }
            // the seed is borrowed until the key holds it, so a refused key leaves no copy of it
            let (seed, stored) = bytes.split_at(32);
            let seed: &[u8; 32] = seed.try_into().map_err(|_| VrfError::KeyMismatch)?;
            let public = public_of(seed);
            if !stored.is_empty() && stored != public {
                return Err(VrfError::KeyMismatch);
            }
            Ok(Self { seed: *seed, public, suite: PhantomData })
        }

        /// The secret key's encoding: the seed, followed by the public key for draft-03, written into storage of its
        /// final size, so no smaller copy of the seed is freed unwiped as it grows.
        pub fn to_bytes(&self) -> Zeroizing<alloc::vec::Vec<u8>> {
            let mut out = Zeroizing::new(alloc::vec::Vec::with_capacity(S::ID.signing_key_length()));
            out.extend_from_slice(&self.seed);
            if S::ID == SuiteId::Draft03 {
                out.extend_from_slice(&self.public);
            }
            out
        }

        /// The verifying key `Y = x B`.
        pub fn verifying_key(&self) -> VerifyingKey<S> {
            let (x, _) = expand(&self.seed);
            VerifyingKey { bytes: self.public, point: EdwardsPoint::mul_base(&x), suite: PhantomData }
        }

        /// The proof and output for `alpha`. Secret scalars meet only constant-time operations; hash-to-curve sees
        /// public inputs only. A nonce `k` of zero is refused (`ZeroNonce`) right after its reduction, before
        /// `Gamma`, `k B` or `k H` is computed: its proof's `s` would be `c x`, and `c` is in the proof, so it would
        /// give the secret scalar away. No input is known to reach it.
        pub fn prove(&self, alpha: &[u8]) -> Result<(Proof<S>, Output<S>), VrfError> {
            self.prove_with(sha512, alpha)
        }

        /// [`Self::prove`] with `nonce_hash` in SHA-512's place for the nonce: the seam a test makes give zero.
        pub(crate) fn prove_with(
            &self,
            nonce_hash: NonceHash,
            alpha: &[u8],
        ) -> Result<(Proof<S>, Output<S>), VrfError> {
            let suite = S::ID;
            let (x, prefix) = expand(&self.seed);
            let h = hash_to_curve(suite, &self.public, alpha)?;
            let hb = encode(&h);
            let wide = Zeroizing::new(nonce_hash(&[&*prefix, &hb]));
            let k = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
            if *k == Scalar::ZERO {
                return Err(VrfError::ZeroNonce);
            }
            let gamma = h * *x;
            let gb = encode(&gamma);
            let c = challenge(suite, &self.public, &hb, &gb, &encode(&EdwardsPoint::mul_base(&k)), &encode(&(h * *k)));
            // c x is as secret as x: held, as k is, until s = k + c x is formed
            let cx = Zeroizing::new(super::scalar16(&c) * *x);
            let s = *cx + *k;
            let mut bytes = [0u8; 80];
            for (o, b) in bytes.iter_mut().zip(gb.iter().chain(c.iter()).chain(s.to_bytes().iter())) {
                *o = *b;
            }
            Ok((Proof { bytes, suite: PhantomData }, Output { bytes: output(suite, &gamma), suite: PhantomData }))
        }
    }

    impl<S: Suite> Clone for SigningKey<S> {
        fn clone(&self) -> Self {
            Self { seed: self.seed, public: self.public, suite: PhantomData }
        }
    }

    impl<S: Suite> fmt::Debug for SigningKey<S> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "vrf::SigningKey<{}>(<redacted>)", S::ID.name())
        }
    }

    impl<S: Suite> PartialEq for SigningKey<S> {
        fn eq(&self, other: &Self) -> bool {
            self.seed.ct_eq(&other.seed).into()
        }
    }

    impl<S: Suite> Eq for SigningKey<S> {}

    /// A key pair from a 32-byte seed (draft-03 keys become `seed || pk`).
    pub fn from_seed<S: Suite>(seed: &[u8]) -> Result<(SigningKey<S>, VerifyingKey<S>), VrfError> {
        let seed: &[u8; 32] = seed.try_into().map_err(|_| super::malformed(VrfSubject::Seed, 32, seed.len()))?;
        let sk = SigningKey { seed: *seed, public: public_of(seed), suite: PhantomData };
        let vk = sk.verifying_key();
        Ok((sk, vk))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, reason = "tests")]

    use alloc::vec::Vec;

    use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};

    use super::{SuiteId, decode, decode_strict};
    use crate::util::sha512;

    /// The strict rule as RFC 8032 states it: decompress, then require the re-encoding to equal the input.
    fn by_reencoding(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
        CompressedEdwardsY(*bytes).decompress().filter(|p| p.compress().to_bytes() == *bytes)
    }

    /// Every `y` from `p - 2` to `2^255 - 1` (the 19 non-canonical ones among them), `0` to `2`, and 4096
    /// pseudo-random encodings, each with both sign bits.
    fn encodings() -> Vec<[u8; 32]> {
        let high = (0xebu8..=0xff).map(|low| {
            let mut y = [0xff; 32];
            y[0] = low;
            y[31] = 0x7f;
            y
        });
        let small = (0u8..=2).map(|low| {
            let mut y = [0; 32];
            y[0] = low;
            y
        });
        let random = (0u32..4096).map(|i| {
            let mut y = [0; 32];
            y.copy_from_slice(&sha512(&[b"vrf decode", &i.to_le_bytes()])[..32]);
            y[31] &= 0x7f;
            y
        });
        high.chain(small)
            .chain(random)
            .flat_map(|y| {
                let mut signed = y;
                signed[31] |= 0x80;
                [y, signed]
            })
            .collect()
    }

    #[test]
    fn strict_decoding_refuses_exactly_what_re_encoding_does() {
        let all = encodings();
        for e in &all {
            assert_eq!(decode_strict(e), by_reencoding(e), "{e:02x?}");
        }
        let accepted = all.iter().filter(|e| decode_strict(e).is_some()).count();
        assert!((3000..6000).contains(&accepted), "both outcomes are exercised: {accepted} of {} accepted", all.len());
    }

    /// Verification hashes a key's bytes as `Y`'s encoding: under either suite's decoding, every key that is not of
    /// small order re-encodes to itself.
    #[test]
    fn a_decoded_key_re_encodes_to_itself() {
        for suite in SuiteId::ALL {
            for e in encodings() {
                if let Some(p) = decode(suite, &e).filter(|p| !p.is_small_order()) {
                    assert_eq!(p.compress().to_bytes(), e, "{suite:?}");
                }
            }
        }
    }
}

#[cfg(all(test, feature = "sign"))]
mod zero_nonce {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::{Draft03, Ell2, Suite, Tai, from_seed, verify};
    use crate::ed25519::NonceHash;
    use crate::error::VrfError;
    use crate::util::sha512;
    use crate::util::zero_nonce::{one, order, zero};

    const ALPHA: &[u8] = b"a nonce of zero";

    /// A nonce hash that reduces to zero mod L (zero, or L itself) is refused as `ZeroNonce`, exactly; a nonce of one
    /// proves, and its proof verifies to the output proved; with SHA-512 the seam is the prover, byte for byte.
    fn refuses_only_zero<S: Suite>() {
        let (key, verifying) = from_seed::<S>(&[9; 32]).unwrap();
        let hashes: [NonceHash; 2] = [zero, order];
        for hash in hashes {
            assert_eq!(key.prove_with(hash, ALPHA), Err(VrfError::ZeroNonce), "{}", S::ID.name());
        }
        let (proof, output) = key.prove_with(one, ALPHA).unwrap();
        assert_eq!(verify(&verifying, ALPHA, &proof), Ok(output), "{}: a nonce of one", S::ID.name());
        assert_eq!(key.prove_with(sha512, ALPHA), key.prove(ALPHA), "{}: the seam with SHA-512", S::ID.name());
    }

    #[test]
    fn every_suite_s_prover_refuses_a_nonce_reducing_to_zero_and_only_that() {
        refuses_only_zero::<Tai>();
        refuses_only_zero::<Ell2>();
        refuses_only_zero::<Draft03>();
    }
}
