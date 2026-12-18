package xyz.kd5ujc.crypto.vrf

import xyz.kd5ujc.crypto.vrf.VrfError.{HashToCurveReason, Subject}
import xyz.kd5ujc.models.crypto_errors.VrfErrorKind

import cafe.cryptography.curve25519.{CompressedEdwardsY, EdwardsPoint}
import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/** The VRF refusals with their exact structured payloads: the suite, what was refused and its widths. */
object VrfErrorSuite extends SimpleIOSuite {

  private def bytes(n: Int): ByteVector = ByteVector.fill(n.toLong)(1)

  pureTest("each suite's wrong widths name the suite, the refused part and the exact widths") {
    val suites =
      Vector[(Vrf[?], Vrf.Suite, Long)]((Vrf.tai, Vrf.Suite.Tai, 32), (Vrf.ell2, Vrf.Suite.Ell2, 32), (Vrf.draft03, Vrf.Suite.Draft03, 64))
    suites.foldLeft(expect.same(3, suites.size)) {
      case (acc, (v, suite, keyLength)) =>
        acc
          .and(expect.same(suite.label, v.name))
          .and(
            expect
              .same(Left(VrfError.Malformed(Subject.SigningKey(suite), keyLength, keyLength - 1)), v.signingKey(bytes(keyLength.toInt - 1)))
          )
          .and(expect.same(Left(VrfError.Malformed(Subject.PublicKey(suite), 32, 33)), v.verifyingKey(bytes(33))))
          .and(expect.same(Left(VrfError.Malformed(Subject.Proof(suite), 80, 0)), v.proof(ByteVector.empty)))
          .and(expect.same(Left(VrfError.Malformed(Subject.Proof(suite), 80, 79)), v.verifyBytes(bytes(31), ByteVector.empty, bytes(79))))
          .and(
            expect.same(Left(VrfError.Malformed(Subject.PublicKey(suite), 32, 31)), v.verifyBytes(bytes(31), ByteVector.empty, bytes(80)))
          )
    }
  }

  pureTest("a seed of the wrong width is refused by its width, before any suite reads it") {
    expect
      .same(Left(VrfError.Malformed(Subject.Seed, 32, 31)), Vrf.fromSeed[EcVrfTai](bytes(31)))
      .and(expect.same(Left(VrfError.Malformed(Subject.Seed, 32, 33)), Vrf.fromSeed[EcVrfDraft03](bytes(33))))
  }

  pureTest("the prover retains its point decoder's own exception as the cause, and proves when it decodes") {
    val injected = new IllegalStateException("not a point")
    val failing = Vrf.taiWith(_ => Left[Throwable, EdwardsPoint](injected).toTry.get)
    val key = Vrf.fromSeed[EcVrfTai](bytes(32)).toOption.get.signing
    val proved = Vrf.taiWith(b => new CompressedEdwardsY(b.toArray).decompress()).prove(key, ByteVector.empty)
    (failing.prove(key, ByteVector.empty) match {
      case Left(VrfError.HashToCurveFailed(HashToCurveReason.PointDecode(cause))) =>
        expect(cause eq injected, "the decoder's exception is the cause")
      case other => failure(s"expected the decoder's exception retained, got $other")
    }).and(expect.same(Vrf.tai.prove(key, ByteVector.empty), proved))

  }

  pureTest("each case has its generated kind, and presentation renders the subject, widths and hash-to-curve reason") {
    val cause = new IllegalArgumentException("not a point")
    val cases = Vector(
      VrfError.Malformed(Subject.Seed, 32, 0),
      VrfError.InvalidPublicKey,
      VrfError.SmallOrderPublicKey,
      VrfError.InvalidGamma,
      VrfError.NonCanonicalScalar,
      VrfError.ChallengeMismatch,
      VrfError.KeyMismatch,
      VrfError.HashToCurveFailed(HashToCurveReason.PointDecode(cause)),
      VrfError.ZeroNonce
    )
    expect
      .same(VrfErrorKind.values.toVector, cases.map(_.kind))
      .and(
        expect.same(
          "ECVRF-ED25519-SHA512-Elligator2 (draft-03) signing key: expected 64 bytes, got 63",
          VrfError.Malformed(Subject.SigningKey(Vrf.Suite.Draft03), 64, 63).message
        )
      )
      .and(expect.same("VRF seed: expected 32 bytes, got 0", cases.head.message))
      .and(expect.same("no counter in 0..255 gave a curve point", VrfError.HashToCurveFailed(HashToCurveReason.CountersExhausted).message))
      .and(expect.same("Elligator 2 produced no point", VrfError.HashToCurveFailed(HashToCurveReason.Elligator2NoPoint).message))
      .and(expect.same("the point's encoding did not decode", VrfError.HashToCurveFailed(HashToCurveReason.PointDecode(cause)).message))
      .and(expect.same("the nonce is zero: its proof would give the secret key away", VrfError.ZeroNonce.message))
  }
}
