package xyz.kd5ujc.crypto.vrf

import xyz.kd5ujc.core.canonical.WireProjection
import xyz.kd5ujc.models.crypto_errors.VrfErrorKind
import xyz.kd5ujc.models.{crypto_errors => wire}

/**
 * A VRF refusal (docs/specs/vrf.md section 3). `Malformed` is a wrong length (the input is not a key, proof or seed of
 * the suite at all); `HashToCurveFailed` is hashing to the curve finding no point (for TAI, probability about 2^-256);
 * `ZeroNonce` is a prover's nonce of zero, whose proof would give the secret scalar away (probability about 2^-252).
 * Its kind is generated from `shared/schemas/crypto-errors.cddl`, and it projects onto its generated wire view
 * ([[VrfError.wireProjection]]); [[message]] renders it for presentation only.
 */
enum VrfError {
  case Malformed(subject: VrfError.Subject, expected: Long, actual: Long)
  case InvalidPublicKey, SmallOrderPublicKey, InvalidGamma, NonCanonicalScalar, ChallengeMismatch, KeyMismatch
  case HashToCurveFailed(reason: VrfError.HashToCurveReason)
  case ZeroNonce

  def kind: VrfErrorKind = this match {
    case Malformed(_, _, _)   => VrfErrorKind.Malformed
    case InvalidPublicKey     => VrfErrorKind.InvalidPublicKey
    case SmallOrderPublicKey  => VrfErrorKind.SmallOrderPublicKey
    case InvalidGamma         => VrfErrorKind.InvalidGamma
    case NonCanonicalScalar   => VrfErrorKind.NonCanonicalScalar
    case ChallengeMismatch    => VrfErrorKind.ChallengeMismatch
    case KeyMismatch          => VrfErrorKind.KeyMismatch
    case HashToCurveFailed(_) => VrfErrorKind.HashToCurveFailed
    case ZeroNonce            => VrfErrorKind.ZeroNonce
  }

  def message: String = this match {
    case Malformed(subject, expected, actual) => s"${subject.label}: expected $expected bytes, got $actual"
    case InvalidPublicKey                     => "the public key is not a point"
    case SmallOrderPublicKey                  => "the public key has small order"
    case InvalidGamma                         => "Gamma is not a point"
    case NonCanonicalScalar                   => "s is not below the group order"
    case ChallengeMismatch                    => "the challenge does not match"
    case KeyMismatch                          => "the stored public key is not the seed's"
    case HashToCurveFailed(reason)            => reason.message
    case ZeroNonce                            => "the nonce is zero: its proof would give the secret key away"
  }
}

object VrfError {

  /** What a `Malformed` refusal's length belongs to. */
  enum Subject {
    case SigningKey(suite: Vrf.Suite)
    case PublicKey(suite: Vrf.Suite)
    case Proof(suite: Vrf.Suite)
    case Seed

    def label: String = this match {
      case SigningKey(suite) => s"${suite.label} signing key"
      case PublicKey(suite)  => s"${suite.label} public key"
      case Proof(suite)      => s"${suite.label} proof"
      case Seed              => "VRF seed"
    }

    /** What the length belongs to on the wire: the suite is the caller's argument, never named there. */
    def view: wire.VrfSubject = this match {
      case SigningKey(_) => wire.VrfSubject.SigningKey
      case PublicKey(_)  => wire.VrfSubject.PublicKey
      case Proof(_)      => wire.VrfSubject.Proof
      case Seed          => wire.VrfSubject.Seed
    }
  }

  enum HashToCurveReason {

    /** TAI: no counter in 0..255 gave a curve point. */
    case CountersExhausted

    /** Elligator 2 (ELL2, draft-03) produced no point. */
    case Elligator2NoPoint

    /** The hashed point's encoding did not decode for proving; the decoder's exception is retained. */
    case PointDecode(cause: Throwable)

    def message: String = this match {
      case CountersExhausted => "no counter in 0..255 gave a curve point"
      case Elligator2NoPoint => "Elligator 2 produced no point"
      case PointDecode(_)    => "the point's encoding did not decode"
    }

    /** The closed tag on the wire; a decoder's failure stays here, as the native cause. */
    def view: wire.VrfHashToCurveReason = this match {
      case CountersExhausted => wire.VrfHashToCurveReason.CountersExhausted
      case Elligator2NoPoint => wire.VrfHashToCurveReason.Elligator2NoPoint
      case PointDecode(_)    => wire.VrfHashToCurveReason.PointDecode
    }
  }

  /** The wire view of a refusal: what a vector pins (conformance.md section 6). */
  given wireProjection: WireProjection[VrfError, wire.VrfError] = {
    case Malformed(subject, expected, actual) => wire.VrfError.Malformed(subject.view, expected, actual)
    case InvalidPublicKey                     => wire.VrfError.InvalidPublicKey
    case SmallOrderPublicKey                  => wire.VrfError.SmallOrderPublicKey
    case InvalidGamma                         => wire.VrfError.InvalidGamma
    case NonCanonicalScalar                   => wire.VrfError.NonCanonicalScalar
    case ChallengeMismatch                    => wire.VrfError.ChallengeMismatch
    case KeyMismatch                          => wire.VrfError.KeyMismatch
    case HashToCurveFailed(reason)            => wire.VrfError.HashToCurveFailed(reason.view)
    case ZeroNonce                            => wire.VrfError.ZeroNonce
  }
}
