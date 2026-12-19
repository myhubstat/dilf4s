package xyz.kd5ujc.crypto

import xyz.kd5ujc.crypto.kes.KesError
import xyz.kd5ujc.crypto.keys.KeyError
import xyz.kd5ujc.crypto.signing.CryptoError
import xyz.kd5ujc.crypto.vrf.VrfError
import xyz.kd5ujc.crypto.zk.{Groth16Error, ZkError}
import xyz.kd5ujc.models.kes_vectors.{KesCheck, KesConstruction, KesOutcome}

import scodec.bits.ByteVector

final case class CryptoFixtureFailure(error: CryptoError | KeyError | VrfError | KesError | ZkError | Groth16Error)
    extends RuntimeException {
  override def getMessage: String = error.toString
}

private[crypto] enum VerificationVerdict {
  case Valid, Invalid, MalformedKey, MalformedMessage, MalformedSignature
}

private[crypto] enum FixtureInvariant {
  case Verification(expected: VerificationVerdict, actual: VerificationVerdict)
  case KeyDecode(
    expected: Option[xyz.kd5ujc.models.crypto_errors.CryptoErrorKind],
    actual:   Option[xyz.kd5ujc.models.crypto_errors.CryptoErrorKind]
  )
  case Derivation(expected: xyz.kd5ujc.models.crypto_errors.KeyErrorKind, actual: Option[xyz.kd5ujc.models.crypto_errors.KeyErrorKind])
  case Vrf(expected: Option[VrfError], actual: Option[VrfError])
  case Kes(
    construction: KesConstruction,
    check:        KesCheck,
    expected:     Either[KesError, KesOutcome.Literal],
    actual:       Either[KesError, KesOutcome.Literal]
  )
  case MissingKesKey(period: Long)
  case ZkPoint(expected: Either[ZkError, scodec.bits.ByteVector], actual: Either[ZkError, scodec.bits.ByteVector])
  case ZkPairing(expected: Either[ZkError, Boolean], actual: Either[ZkError, Boolean])
  case Groth16(expected: Either[Groth16Error, Unit], actual: Either[Groth16Error, Unit])

  /** A Groth16 key point the reference must hold as a typed point is the identity: the row is one it cannot run. */
  case Groth16KeyIdentity(point: xyz.kd5ujc.models.crypto_errors.Groth16KeyPoint, index: Option[Long])

  /** A key the reference cannot hold, refused by the spec's key order otherwise than the row says, or not at all. */
  case Groth16KeyOrder(
    expected: xyz.kd5ujc.models.crypto_errors.Groth16Error,
    actual:   Option[xyz.kd5ujc.models.crypto_errors.Groth16Error]
  )
  case GethRows(corpus: xyz.kd5ujc.crypto.zk.ZkFixtures.GethCorpus, actual: Int)
  case GethPartialPair(width: Long)
  case GethHex(corpus: xyz.kd5ujc.crypto.zk.ZkFixtures.GethCorpus, row: Int, field: xyz.kd5ujc.crypto.zk.ZkFixtures.GethField)
  case GethPairingOutput(row: Int)
  case Sp1Hex(fixture: xyz.kd5ujc.crypto.zk.ZkFixtures.Sp1Fixture, field: xyz.kd5ujc.crypto.zk.ZkFixtures.Sp1Field)
  case Sp1Width(
    fixture:  xyz.kd5ujc.crypto.zk.ZkFixtures.Sp1Fixture,
    field:    xyz.kd5ujc.crypto.zk.ZkFixtures.Sp1Field,
    expected: Long,
    actual:   Long
  )
  case Sp1Empty(fixture: xyz.kd5ujc.crypto.zk.ZkFixtures.Sp1Fixture, field: xyz.kd5ujc.crypto.zk.ZkFixtures.Sp1Field)
  case Sigma(
    expected: Either[xyz.kd5ujc.crypto.sigma.SigmaError, xyz.kd5ujc.models.sigma_refusal_vectors.SigmaOutcome.Literal],
    actual:   Either[xyz.kd5ujc.crypto.sigma.SigmaError, xyz.kd5ujc.models.sigma_refusal_vectors.SigmaOutcome.Literal]
  )
  case Ecrecover(row: String, expected: EcrecoverOutcome, actual: EcrecoverOutcome)
  case EcrecoverSigner(seed: Int)
  case Eip2333(testCase: Int, expected: BigInt, actual: ByteVector)
  case Eip2333Refusal(expected: CryptoError, actual: Option[CryptoError])
  case EcrecoverPrecompile, EcrecoverGeneratorAddress, EcrecoverReducedPoint, Eip2333Bip39Seed
  case MissingEdwardsPoint, MissingOffCurvePoint, MissingNonCanonicalPoint, NotSmallOrder, PopRejected, DerivationMismatch, ZeroScalar,
    NotTheIdentity
}

private[crypto] final case class FixtureViolation(reason: FixtureInvariant) extends RuntimeException {
  override def getMessage: String = reason.toString
}

/**
 * Hex in a committed fixture, read strictly: an even count of lowercase digits, nothing else (scodec's `fromHex` also
 * reads a lone digit, whitespace, separators and upper case, which a fixture must not hold).
 */
private[crypto] object FixtureHex {
  private def lowercase(t: String): Boolean = t.length % 2 == 0 && t.forall(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))

  /** Bare digit pairs. */
  def digits(t: String): Option[ByteVector] = Option.when(lowercase(t))(ByteVector.fromHex(t)).flatten

  /** `0x` then digit pairs. */
  def prefixed(t: String): Option[ByteVector] = Option.when(t.startsWith("0x"))(digits(t.drop(2))).flatten
}

private[crypto] object FixtureViolation {
  def ensure(condition: Boolean, reason: FixtureInvariant): Unit = Either.cond(condition, (), FixtureViolation(reason)).toTry.get
}
