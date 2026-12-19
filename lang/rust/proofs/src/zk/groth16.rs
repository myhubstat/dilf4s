//! Groth16 over BN254 (docs/specs/zk.md §2), and SP1's Groth16 wrapper ([`sp1`]).
//!
//! A proof is 256 bytes, `A (G1) || B (G2) || C (G1)`; `A`, `B` and `C` must not be the identity, and each public
//! input must be below `r`. With `L = IC_0 + sum x_i IC_(i+1)`, the proof is accepted if and only if
//! `e(-A, B) e(alpha, beta) e(L, gamma) e(C, delta) = 1`. The checks run in the reference's order, so each refusal is
//! the same [`Groth16Error`] kind.

use alloc::vec::Vec;

use bn::{Fr, G1, G2, Group, Gt};

use super::{G1_BYTES, G2_BYTES, WORD_BYTES, ZkError, decode_g1, decode_g2, width};

/// A proof's width.
pub const PROOF_BYTES: usize = 256;

/// `r`, the order of G1 and G2, big-endian.
const R: [u8; WORD_BYTES] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8,
    0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Why a proof was not accepted: not a proof or input of the expected shape (`Malformed`: lengths, non-canonical field
/// elements, the number of inputs); well formed but invalid (`InvalidProof`: a point off the curve, outside the
/// subgroup or the identity, or an input not below `r`); the pairing equation failing (`PairingCheckFailed`); or a
/// wrapper's framing check (`Rejected`: SP1's selector, exit code or VK root). Generated from
/// `shared/schemas/crypto-errors.cddl`.
pub use dilf4s_core::generated::crypto_errors::{
    Groth16Coordinate, Groth16Error, Groth16ErrorKind, Groth16Framing, Groth16InvalidReason, Groth16KeyPoint,
    Groth16MalformedReason, Groth16ProofPoint, Groth16Subject,
};

/// A BN254 refusal inside a Groth16 check: a malformed encoding is malformed, an invalid point an invalid proof.
fn groth16_of(e: ZkError) -> Groth16Error {
    match e {
        ZkError::Malformed { reason } => malformed(Groth16MalformedReason::Curve { reason }),
        ZkError::InvalidPoint { reason } => invalid(Groth16InvalidReason::Curve { reason }),
    }
}

const fn malformed(reason: Groth16MalformedReason) -> Groth16Error {
    Groth16Error::Malformed { reason }
}

const fn invalid(reason: Groth16InvalidReason) -> Groth16Error {
    Groth16Error::InvalidProof { reason }
}

/// `Malformed`: `subject` is `actual` bytes where it is `expected`.
pub fn wrong_width(subject: Groth16Subject, expected: usize, actual: usize) -> Groth16Error {
    malformed(Groth16MalformedReason::Width { subject, index: None, expected: width(expected), actual: width(actual) })
}

/// A verifying key `(alpha, beta, gamma, delta, IC)`, its points checked when it is built.
#[derive(Clone, Debug)]
pub struct VerifyingKey {
    alpha: G1,
    beta: G2,
    gamma: G2,
    delta: G2,
    ic0: G1,
    ic: Vec<G1>,
}

impl VerifyingKey {
    /// A key from its encoded points; `ic` holds `IC_0` then one point per public input. Every point must be a
    /// valid, finite point: an identity in a key could cancel terms of the pairing equation, so that some proof would
    /// verify for every input.
    pub fn from_bytes(
        alpha: &[u8; G1_BYTES],
        beta: &[u8; G2_BYTES],
        gamma: &[u8; G2_BYTES],
        delta: &[u8; G2_BYTES],
        ic: &[[u8; G1_BYTES]],
    ) -> Result<Self, Groth16Error> {
        Self::of_points(alpha, beta, gamma, delta, ic)
    }

    /// A key from its points as bytes of any width (zk.md section 2): every point's width first, in field order (`alpha`,
    /// `beta`, `gamma`, `delta`, then each IC point), each refused as `Malformed` `Width` naming it; then the checks of
    /// [`VerifyingKey::from_bytes`], on the points as given: none is copied, and an IC point is read again only when its
    /// turn to be decoded comes. A caller holding owned points passes them without collecting them first.
    pub fn from_slices<P: AsRef<[u8]>>(
        alpha: &[u8],
        beta: &[u8],
        gamma: &[u8],
        delta: &[u8],
        ic: &[P],
    ) -> Result<Self, Groth16Error> {
        measured(alpha, G1_BYTES, Groth16Subject::Alpha, None)?;
        measured(beta, G2_BYTES, Groth16Subject::Beta, None)?;
        measured(gamma, G2_BYTES, Groth16Subject::Gamma, None)?;
        measured(delta, G2_BYTES, Groth16Subject::Delta, None)?;
        (0u64..).zip(ic).try_for_each(|(i, p)| measured(p.as_ref(), G1_BYTES, Groth16Subject::Ic, Some(i)))?;
        Self::of_points(
            borrowed(alpha, Groth16Subject::Alpha, None)?,
            borrowed(beta, Groth16Subject::Beta, None)?,
            borrowed(gamma, Groth16Subject::Gamma, None)?,
            borrowed(delta, Groth16Subject::Delta, None)?,
            ic,
        )
    }

    /// The key of points whose widths are known: the IC count (`EmptyIc`), then each point decoded and not the
    /// identity, in field order. An IC point is borrowed when its turn comes, so nothing is read or copied for a point
    /// after the first refusal.
    fn of_points<T: AsRef<[u8]>>(
        alpha: &[u8; G1_BYTES],
        beta: &[u8; G2_BYTES],
        gamma: &[u8; G2_BYTES],
        delta: &[u8; G2_BYTES],
        ic: &[T],
    ) -> Result<Self, Groth16Error> {
        let (first, rest) = ic.split_first().ok_or(malformed(Groth16MalformedReason::EmptyIc))?;
        let alpha = finite_g1(alpha, Groth16KeyPoint::Alpha, None)?;
        let beta = finite_g2(beta, Groth16KeyPoint::Beta)?;
        let gamma = finite_g2(gamma, Groth16KeyPoint::Gamma)?;
        let delta = finite_g2(delta, Groth16KeyPoint::Delta)?;
        let ic0 = ic_point(first, 0).and_then(|p| finite_g1(p, Groth16KeyPoint::Ic, Some(0)))?;
        let ic = (1u64..)
            .zip(rest)
            .map(|(i, p)| ic_point(p, i).and_then(|p| finite_g1(p, Groth16KeyPoint::Ic, Some(i))))
            .collect::<Result<_, _>>()?;
        Ok(Self { alpha, beta, gamma, delta, ic0, ic })
    }

    /// The number of public inputs a proof under this key takes.
    pub fn public_inputs(&self) -> usize {
        self.ic.len()
    }
}

/// `Malformed` `Width`: a key's point `subject` (an IC point at `index`) is `actual` bytes where it is `expected`.
fn key_width(subject: Groth16Subject, index: Option<u64>, expected: usize, actual: usize) -> Groth16Error {
    malformed(Groth16MalformedReason::Width { subject, index, expected: width(expected), actual: width(actual) })
}

/// A key's point `subject` (an IC point at `index`) measured, its length alone: `expected` bytes, or refused.
fn measured(bytes: &[u8], expected: usize, subject: Groth16Subject, index: Option<u64>) -> Result<(), Groth16Error> {
    if bytes.len() == expected { Ok(()) } else { Err(key_width(subject, index, expected, bytes.len())) }
}

/// A key's point `subject` (an IC point at `index`) of exactly `N` bytes, borrowed as an array: nothing is copied.
fn borrowed<const N: usize>(
    bytes: &[u8],
    subject: Groth16Subject,
    index: Option<u64>,
) -> Result<&[u8; N], Groth16Error> {
    <&[u8; N]>::try_from(bytes).map_err(|_| key_width(subject, index, N, bytes.len()))
}

/// IC point `index`, given as its encoding or as bytes whose width was measured: borrowed as the encoding.
fn ic_point<P: AsRef<[u8]>>(p: &P, index: u64) -> Result<&[u8; G1_BYTES], Groth16Error> {
    borrowed(p.as_ref(), Groth16Subject::Ic, Some(index))
}

/// A key's G1 point `point` (an IC point at `index`), valid and not the identity.
fn finite_g1(bytes: &[u8; G1_BYTES], point: Groth16KeyPoint, index: Option<u64>) -> Result<G1, Groth16Error> {
    let p = decode_g1(bytes).map_err(groth16_of)?;
    if p.is_zero() { Err(malformed(Groth16MalformedReason::KeyIdentity { point, index })) } else { Ok(p) }
}

/// A key's G2 point `point`, valid and not the identity.
fn finite_g2(bytes: &[u8; G2_BYTES], point: Groth16KeyPoint) -> Result<G2, Groth16Error> {
    let p = decode_g2(bytes).map_err(groth16_of)?;
    if p.is_zero() { Err(malformed(Groth16MalformedReason::KeyIdentity { point, index: None })) } else { Ok(p) }
}

/// Whether `x`, 32 bytes big-endian, is below `r`.
fn in_fr(x: &[u8; WORD_BYTES]) -> bool {
    x < &R
}

/// A proof that passed its own checks: `-A`'s encoding, and `B`'s and `C`'s bytes, not yet decoded.
struct Parsed<'a> {
    neg_a: [u8; G1_BYTES],
    b: &'a [u8],
    c: &'a [u8],
}

/// A proof's own checks, in zk.md section 2's order: its width, an identity among `A`, `B` and `C`, then `A`'s
/// coordinates canonical (negating `A` needs them).
fn parse(proof: &[u8]) -> Result<Parsed<'_>, Groth16Error> {
    let proof: &[u8; PROOF_BYTES] =
        proof.try_into().map_err(|_| wrong_width(Groth16Subject::Proof, PROOF_BYTES, proof.len()))?;
    let (a, rest) = proof.split_at(G1_BYTES);
    let (b, c) = rest.split_at(G2_BYTES);
    for (p, point) in [(a, Groth16ProofPoint::A), (b, Groth16ProofPoint::B), (c, Groth16ProofPoint::C)] {
        if p.iter().all(|x| *x == 0) {
            return Err(invalid(Groth16InvalidReason::Identity { point }));
        }
    }
    Ok(Parsed { neg_a: decode_coordinates(a)?, b, c })
}

/// A proof's own checks (zk.md section 2, steps 1 to 3), which come before any input is read: its width, an identity
/// among `A`, `B` and `C`, and `A`'s coordinates canonical. A binding that reads the inputs itself (their number, then
/// each one's width) makes these first, as [`verify`] does.
pub fn check_proof(proof: &[u8]) -> Result<(), Groth16Error> {
    parse(proof).map(|_| ())
}

/// Verifies `proof` for `inputs` (each 32 bytes big-endian, below `r`) under `vk`.
pub fn verify(vk: &VerifyingKey, proof: &[u8], inputs: &[[u8; WORD_BYTES]]) -> Result<(), Groth16Error> {
    // the proof's own checks before the inputs': negating A needs A's coordinates
    let Parsed { neg_a: a, b, c } = parse(proof)?;
    if inputs.len() != vk.public_inputs() {
        return Err(malformed(Groth16MalformedReason::InputCount {
            expected: width(vk.public_inputs()),
            actual: width(inputs.len()),
        }));
    }
    let not_in_fr = |index: u64| invalid(Groth16InvalidReason::InputNotInField { index });
    if let Some(index) = (0u64..).zip(inputs).find_map(|(i, x)| (!in_fr(x)).then_some(i)) {
        return Err(not_in_fr(index));
    }
    let l = (0u64..)
        .zip(inputs.iter().zip(&vk.ic))
        .try_fold(vk.ic0, |acc, (i, (x, p))| Fr::from_slice(x).map(|s| acc + *p * s).map_err(|_| not_in_fr(i)))?;
    let neg_a = decode_g1(&a).map_err(groth16_of)?;
    let (b, c) = (decode_g2(b).map_err(groth16_of)?, decode_g1(c).map_err(groth16_of)?);
    let pairs: Vec<(G1, G2)> = [(neg_a, b), (vk.alpha, vk.beta), (l, vk.gamma), (c, vk.delta)]
        .into_iter()
        .filter(|(p, q)| !p.is_zero() && !q.is_zero())
        .collect();
    if pairs.is_empty() || bn::pairing_batch(&pairs) == Gt::one() {
        Ok(())
    } else {
        Err(Groth16Error::PairingCheckFailed)
    }
}

/// `-A`'s encoding: A's coordinates, each checked canonical, with `y` negated modulo `p`. Whether the point is on the
/// curve is checked when it is decoded for the pairing, as the reference does.
fn decode_coordinates(a: &[u8]) -> Result<[u8; G1_BYTES], Groth16Error> {
    let (x, y) = a.split_at(WORD_BYTES);
    let non_canonical = |coordinate| malformed(Groth16MalformedReason::NonCanonical { coordinate });
    let ax = bn::Fq::from_slice(x).map_err(|_| non_canonical(Groth16Coordinate::AX))?;
    let ay = bn::Fq::from_slice(y).map_err(|_| non_canonical(Groth16Coordinate::AY))?;
    Ok(encode_coordinates(ax, -ay))
}

/// `x || y`, whether or not the point is on the curve.
fn encode_coordinates(x: bn::Fq, y: bn::Fq) -> [u8; G1_BYTES] {
    let mut out = [0u8; G1_BYTES];
    for (o, b) in out.iter_mut().zip(super::to_word(x).into_iter().chain(super::to_word(y))) {
        *o = b;
    }
    out
}

/// SP1's Groth16 wrapper (`SP1VerifierGroth16.sol`, circuit v6.1.0): `proofBytes = selector (4) || exitCode ||
/// vkRoot || nonce || proof (8 words)`, public inputs `[programVKey, sha256(publicValues) mod 2^253, exitCode, vkRoot,
/// nonce]`.
pub mod sp1 {
    use dilf4s_core::hash::{Hasher, Sha256};

    use super::{
        G1_BYTES, G2_BYTES, Groth16Error, Groth16Framing, Groth16Subject, VerifyingKey, WORD_BYTES, verify as groth16,
        wrong_width,
    };

    /// The verifier selector, `bytes4(verifierHash)`.
    pub const SELECTOR: [u8; 4] = [0x43, 0x88, 0xa2, 0x1c];
    /// `proofBytes`' width.
    pub const PROOF_BYTES: usize = 4 + WORD_BYTES * 11;
    /// The recursion VK root an accepted proof commits to.
    pub const VK_ROOT: [u8; WORD_BYTES] = [
        0x00, 0x2f, 0x85, 0x0e, 0xe9, 0x98, 0x97, 0x4d, 0x6c, 0xc0, 0x0e, 0x50, 0xcd, 0x08, 0x14, 0xb0, 0x98, 0xc0,
        0x5b, 0xfa, 0xde, 0x46, 0x6d, 0x28, 0x57, 0x32, 0x40, 0xd0, 0x57, 0xf2, 0x53, 0x52,
    ];

    // the verifying key of SP1VerifierGroth16.sol (circuit v6.1.0) in EIP-197 encodings; the contract stores beta,
    // gamma and delta negated, and these are negated back
    #[rustfmt::skip]
    const ALPHA: [u8; G1_BYTES] = [0x21, 0xc7, 0xd7, 0x28, 0xa5, 0xfd, 0x96, 0x1f, 0xc1, 0x79, 0xec, 0x5e, 0xab, 0x93, 0x8f, 0x56, 0x4d, 0xeb, 0xa5, 0xb2, 0x71, 0xe1, 0xc9, 0x0c, 0x2c, 0x29, 0xa7, 0x96, 0x48, 0x41, 0x8f, 0xc1, 0x23, 0x17, 0xbd, 0x9b, 0x64, 0x48, 0x30, 0xef, 0x5f, 0xfe, 0xc1, 0xc2, 0xd4, 0x6b, 0x54, 0x42, 0xaa, 0x80, 0x29, 0xd4, 0x1e, 0xb5, 0x8f, 0xb8, 0xfc, 0x93, 0x9f, 0xb0, 0x33, 0x65, 0xe0, 0x0e];
    #[rustfmt::skip]
    const BETA: [u8; G2_BYTES] = [0x1c, 0x3c, 0x93, 0x39, 0x84, 0x92, 0x25, 0x98, 0x0c, 0x7d, 0x3f, 0x82, 0x4f, 0x80, 0xd1, 0x9e, 0x2a, 0x9c, 0x25, 0x54, 0xb6, 0xab, 0x21, 0x60, 0xfa, 0x96, 0x35, 0x52, 0x8f, 0x69, 0x3f, 0xc0, 0x0d, 0x96, 0x45, 0x38, 0xda, 0x26, 0x53, 0xf2, 0xe6, 0x24, 0x99, 0x57, 0x1e, 0x6c, 0x78, 0xaf, 0xb8, 0x90, 0x9d, 0x3e, 0xa8, 0x10, 0x7f, 0x30, 0x6b, 0xd6, 0x92, 0x82, 0x53, 0x68, 0x0a, 0x3a, 0x2c, 0x8e, 0x3c, 0x3c, 0x51, 0x53, 0xef, 0x35, 0xc0, 0x1b, 0xad, 0xda, 0xc0, 0xd2, 0xe2, 0x4d, 0xfe, 0xe9, 0xdd, 0x92, 0x2d, 0x81, 0x9a, 0xae, 0x54, 0xfa, 0x90, 0xe1, 0x75, 0xf9, 0x62, 0x5e, 0x26, 0x77, 0xb0, 0x2e, 0x19, 0x99, 0x03, 0xc8, 0x13, 0x1b, 0x8e, 0x9f, 0xaf, 0xaa, 0x7d, 0x5b, 0x0e, 0xed, 0xa4, 0x06, 0xcf, 0x3d, 0x19, 0x0e, 0x01, 0xcf, 0xdc, 0xe8, 0x81, 0xab, 0x30, 0xca];
    #[rustfmt::skip]
    const GAMMA: [u8; G2_BYTES] = [0x19, 0x8e, 0x93, 0x93, 0x92, 0x0d, 0x48, 0x3a, 0x72, 0x60, 0xbf, 0xb7, 0x31, 0xfb, 0x5d, 0x25, 0xf1, 0xaa, 0x49, 0x33, 0x35, 0xa9, 0xe7, 0x12, 0x97, 0xe4, 0x85, 0xb7, 0xae, 0xf3, 0x12, 0xc2, 0x18, 0x00, 0xde, 0xef, 0x12, 0x1f, 0x1e, 0x76, 0x42, 0x6a, 0x00, 0x66, 0x5e, 0x5c, 0x44, 0x79, 0x67, 0x43, 0x22, 0xd4, 0xf7, 0x5e, 0xda, 0xdd, 0x46, 0xde, 0xbd, 0x5c, 0xd9, 0x92, 0xf6, 0xed, 0x09, 0x06, 0x89, 0xd0, 0x58, 0x5f, 0xf0, 0x75, 0xec, 0x9e, 0x99, 0xad, 0x69, 0x0c, 0x33, 0x95, 0xbc, 0x4b, 0x31, 0x33, 0x70, 0xb3, 0x8e, 0xf3, 0x55, 0xac, 0xda, 0xdc, 0xd1, 0x22, 0x97, 0x5b, 0x12, 0xc8, 0x5e, 0xa5, 0xdb, 0x8c, 0x6d, 0xeb, 0x4a, 0xab, 0x71, 0x80, 0x8d, 0xcb, 0x40, 0x8f, 0xe3, 0xd1, 0xe7, 0x69, 0x0c, 0x43, 0xd3, 0x7b, 0x4c, 0xe6, 0xcc, 0x01, 0x66, 0xfa, 0x7d, 0xaa];
    #[rustfmt::skip]
    const DELTA: [u8; G2_BYTES] = [0x11, 0xb7, 0xe9, 0x27, 0x61, 0x71, 0xbb, 0x0e, 0xfd, 0x64, 0x7f, 0xc6, 0x3e, 0x38, 0xbb, 0xfb, 0xa3, 0x07, 0x6f, 0x20, 0xda, 0xca, 0x8c, 0xd5, 0x2b, 0xcc, 0x72, 0x84, 0xd9, 0xb1, 0xc6, 0xeb, 0x17, 0x23, 0x61, 0x65, 0x33, 0xdd, 0x6a, 0xe5, 0x35, 0x02, 0xc9, 0xc5, 0x06, 0xa8, 0x1f, 0x23, 0xf5, 0x43, 0xd6, 0x87, 0x50, 0xb5, 0x13, 0x3e, 0xbf, 0xbe, 0x1f, 0x47, 0x46, 0xb3, 0xb0, 0x11, 0x0c, 0x46, 0x84, 0x81, 0x02, 0x02, 0xd5, 0x1d, 0x39, 0xe2, 0xb0, 0x93, 0xa0, 0xa9, 0x18, 0x7a, 0xfa, 0xcb, 0x75, 0xe2, 0x03, 0x00, 0x01, 0x70, 0xf2, 0x36, 0x87, 0xb2, 0xcc, 0x78, 0x6b, 0x26, 0x05, 0x86, 0x5c, 0x70, 0x1a, 0x78, 0x2e, 0x7a, 0x81, 0x54, 0x96, 0x13, 0xe8, 0xf8, 0x83, 0x2f, 0x6a, 0x6d, 0x86, 0xa8, 0x09, 0xca, 0x79, 0x4f, 0xd7, 0xe9, 0x9b, 0x54, 0xe6, 0x26, 0x08, 0x0c];
    #[rustfmt::skip]
    const IC: [[u8; G1_BYTES]; 6] = [
        [0x2c, 0xd6, 0xbf, 0x7f, 0x16, 0x4a, 0xf0, 0xb6, 0xb0, 0xbb, 0xbe, 0x0f, 0xdc, 0xb0, 0x6e, 0xe0, 0xc1, 0xba, 0x07, 0xf8, 0xe6, 0xeb, 0x2f, 0x9f, 0x39, 0x43, 0xa9, 0x0c, 0xb1, 0xd4, 0x02, 0x90, 0x0a, 0x76, 0xf7, 0xe6, 0xe8, 0xa7, 0x8d, 0x71, 0x64, 0x9e, 0xb7, 0xe3, 0x13, 0x20, 0x18, 0x88, 0x5e, 0x2f, 0x57, 0xcc, 0xca, 0x64, 0x39, 0x47, 0x38, 0xe7, 0x46, 0xc6, 0x3c, 0x9f, 0xa8, 0x3b],
        [0x0f, 0x54, 0x60, 0xf3, 0xb7, 0x22, 0x17, 0x05, 0x43, 0x5e, 0x74, 0x5d, 0xa2, 0x1e, 0x27, 0x65, 0x36, 0x37, 0x9c, 0x01, 0x13, 0xc1, 0x3c, 0x42, 0x55, 0xe7, 0xae, 0x10, 0x1f, 0x1e, 0x90, 0xbf, 0x02, 0x2b, 0x4d, 0x6c, 0x4b, 0x7d, 0xbd, 0xee, 0xd5, 0x28, 0xd5, 0xab, 0xe6, 0xed, 0xdd, 0x6f, 0x2b, 0xd4, 0xae, 0x4b, 0x9b, 0x04, 0x50, 0xdc, 0x18, 0x90, 0x1f, 0xc7, 0x27, 0xda, 0x79, 0x9c],
        [0x0b, 0x0a, 0xe6, 0xe4, 0x91, 0xbc, 0x04, 0xc5, 0x44, 0xda, 0x9e, 0x8c, 0xd4, 0x85, 0x7d, 0x20, 0x1b, 0x4c, 0xfa, 0x02, 0x22, 0xdb, 0xe9, 0x6a, 0xac, 0x97, 0xf0, 0x44, 0xfd, 0xf1, 0xc9, 0x22, 0x12, 0x3e, 0x06, 0x4d, 0x2f, 0xfd, 0xb7, 0xf8, 0x09, 0x4b, 0x72, 0x7c, 0xde, 0x1c, 0x0b, 0xee, 0xa6, 0xd4, 0xd5, 0x51, 0xe5, 0x74, 0x3a, 0x33, 0x68, 0x04, 0xf8, 0xef, 0xfb, 0x7f, 0x07, 0xac],
        [0x09, 0x7c, 0x87, 0x5a, 0x6e, 0xbd, 0x09, 0x99, 0xb0, 0x6e, 0x72, 0x67, 0xff, 0x3d, 0x8a, 0x6b, 0xf8, 0x59, 0xbb, 0x96, 0x35, 0xab, 0xae, 0x07, 0xcb, 0x6b, 0x35, 0x34, 0xba, 0x40, 0x9a, 0x83, 0x2d, 0x84, 0xb7, 0x3f, 0xb0, 0xf3, 0x97, 0xe3, 0x56, 0xb5, 0x24, 0xf2, 0xd0, 0xe9, 0xdd, 0xc9, 0xd0, 0xf6, 0xac, 0x75, 0xe5, 0x66, 0x04, 0x11, 0x47, 0xee, 0x85, 0x54, 0x87, 0x91, 0x83, 0xec],
        [0x18, 0x07, 0x20, 0x4d, 0xdc, 0xd2, 0x75, 0x06, 0xba, 0x72, 0xe1, 0x7b, 0x55, 0x22, 0x7b, 0x0b, 0xf3, 0x10, 0x13, 0x6e, 0xcb, 0x40, 0xc7, 0x4a, 0xcd, 0x52, 0xf3, 0xcc, 0xfb, 0xcb, 0xa9, 0xf7, 0x01, 0x10, 0x78, 0xb5, 0xc7, 0x76, 0x7f, 0xe7, 0x3b, 0xb5, 0x42, 0x41, 0xdc, 0xd1, 0x43, 0xee, 0x80, 0x5e, 0xa4, 0x38, 0x3d, 0x48, 0xd4, 0x6b, 0xce, 0xd1, 0x29, 0x48, 0x2c, 0x8c, 0x20, 0x21],
        [0x00, 0x8c, 0x7b, 0x7c, 0x98, 0xd7, 0x8c, 0x07, 0xa2, 0xc4, 0xbe, 0x5f, 0x6b, 0xe7, 0x08, 0x2b, 0xa4, 0x10, 0x21, 0x61, 0x1f, 0x9a, 0x2d, 0xfc, 0x01, 0x6f, 0x8b, 0xbb, 0x37, 0xd3, 0x6b, 0xee, 0x09, 0xce, 0x6d, 0x24, 0x6b, 0xae, 0xac, 0x24, 0xb5, 0xa4, 0x04, 0xca, 0x17, 0x5c, 0x2c, 0xc4, 0xa9, 0x74, 0xe2, 0x17, 0x17, 0x6f, 0xe2, 0xec, 0x2a, 0x6c, 0x22, 0xeb, 0x60, 0xfd, 0x65, 0xc1],
    ];

    /// The verifying key of `SP1VerifierGroth16.sol` (circuit v6.1.0). Decoding checks its points; build it once and
    /// pass it to [`verify_with`] where proofs are verified repeatedly.
    pub fn verifying_key() -> Result<VerifyingKey, Groth16Error> {
        VerifyingKey::from_bytes(&ALPHA, &BETA, &GAMMA, &DELTA, &IC)
    }

    /// `sha256(publicValues)` with its top three bits cleared: an element of Fr.
    pub fn hash_public_values(public_values: &[u8]) -> [u8; WORD_BYTES] {
        let mut h = Sha256::hash_parts(&[public_values]);
        if let Some(first) = h.first_mut() {
            *first &= 0x1f;
        }
        h
    }

    /// Verifies an SP1 Groth16 proof that the program with key `program_vkey` committed `public_values`.
    pub fn verify(program_vkey: &[u8], public_values: &[u8], proof_bytes: &[u8]) -> Result<(), Groth16Error> {
        verify_with(&verifying_key()?, program_vkey, public_values, proof_bytes)
    }

    /// [`verify_with`]'s widths from the arguments' lengths alone, in its order: the program key's, then the framed
    /// proof's. A binding that copies its arguments measures them with this first, so a refusal copies nothing.
    pub fn widths(program_vkey: usize, proof_bytes: usize) -> Result<(), Groth16Error> {
        if program_vkey != WORD_BYTES {
            return Err(wrong_width(Groth16Subject::ProgramVKey, WORD_BYTES, program_vkey));
        }
        if proof_bytes != PROOF_BYTES {
            return Err(wrong_width(Groth16Subject::ProofBytes, PROOF_BYTES, proof_bytes));
        }
        Ok(())
    }

    /// [`verify`] under a key already built by [`verifying_key`].
    pub fn verify_with(
        vk: &VerifyingKey,
        program_vkey: &[u8],
        public_values: &[u8],
        proof_bytes: &[u8],
    ) -> Result<(), Groth16Error> {
        widths(program_vkey.len(), proof_bytes.len())?;
        let program: &[u8; WORD_BYTES] = program_vkey
            .try_into()
            .map_err(|_| wrong_width(Groth16Subject::ProgramVKey, WORD_BYTES, program_vkey.len()))?;
        let framed_width = || wrong_width(Groth16Subject::ProofBytes, PROOF_BYTES, proof_bytes.len());
        let framed: &[u8; PROOF_BYTES] = proof_bytes.try_into().map_err(|_| framed_width())?;
        let (selector, rest) = framed.split_at(SELECTOR.len());
        let (header, proof) = rest.split_at(WORD_BYTES * 3);
        // the header is 96 bytes of the checked width: the refusal names that width, which no input reaches here
        let [exit_code, vk_root, nonce] =
            super::super::words::<{ WORD_BYTES * 3 }, 3>(header.try_into().map_err(|_| framed_width())?);
        let rejected = |framing| Err(Groth16Error::Rejected { framing });
        if selector != SELECTOR {
            return rejected(Groth16Framing::Selector);
        }
        if exit_code.iter().any(|b| *b != 0) {
            return rejected(Groth16Framing::ExitCode);
        }
        if *vk_root != VK_ROOT {
            return rejected(Groth16Framing::VkRoot);
        }
        groth16(vk, proof, &[*program, hash_public_values(public_values), *exit_code, *vk_root, *nonce])
    }
}
