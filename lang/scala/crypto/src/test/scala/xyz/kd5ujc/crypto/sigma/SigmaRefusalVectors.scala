package xyz.kd5ujc.crypto.sigma

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor, ValueKind}
import xyz.kd5ujc.crypto.{FixtureInvariant, FixtureViolation, WireJson}
import xyz.kd5ujc.models.sigma_refusal_vectors.SigmaOutcome

import io.circe.Json
import io.circe.syntax._
import scodec.bits.{ByteVector, hex}
import weaver.SimpleIOSuite

/**
 * `shared/vectors/sigma_refusals_v3.json` (docs/specs/sigma.md §6): calls to `sigma_verify` with the reference's
 * outcome, a refusal as its [[SigmaError]]'s whole wire view; and our outcome on every case of the two Ergo-checked vector files,
 * whose tamperings record only Ergo's verdict.
 */
object SigmaRefusalVectors {

  val path: Path = Paths.get("shared", "vectors", "sigma_refusals_v3.json")

  /** An outcome: the whole refusal, or `accepted` / `rejected`. */
  type Outcome = Either[SigmaError, SigmaOutcome.Literal]

  private def verdict(r: Either[SigmaError, Boolean]): Outcome = r.map(ok => if (ok) SigmaOutcome.Accepted else SigmaOutcome.Rejected)

  /** The vectors pin an outcome by its literal, or a refusal whole: its wire view. */
  private def wire(o: Outcome): Json = o.fold(WireJson.refusal(_), _.wire.asJson)

  /** A proposition's canonical value, then its proof checked against it. */
  def outcome(proposition: CanonicalValue, proof: ByteVector, message: ByteVector): Outcome =
    verdict(SigmaProp.decode(proposition).flatMap(Sigma.check(_, proof, message)))

  /** A fixture this generator builds that the code under test refuses, with the refusal retained. */
  final case class FixtureFailure(error: SigmaError | SigmaProver.Error | CanonicalError | Cbor.TooLarge) extends RuntimeException {
    override def getMessage: String = error.toString
  }

  private def get[E <: SigmaError | SigmaProver.Error | CanonicalError | Cbor.TooLarge, A](e: Either[E, A]): A =
    e.left.map(FixtureFailure(_)).toTry.get

  private def obj(fields: (String, CanonicalValue)*): CanonicalValue = get(CanonicalValue.map(fields))
  private def text(s:     String): CanonicalValue = get(CanonicalValue.text(s))
  private def array(vs:   CanonicalValue*): CanonicalValue = get(CanonicalValue.array(vs.toVector))

  private def dlogValue(pk: ByteVector): CanonicalValue = obj("type" -> text("dlog"), "pk" -> CBytes(pk))

  /** Outcomes equal, a decoder's retained refusal by its class: each decoding throws its own instance. */
  private def same(a: Outcome, b: Outcome): Boolean = (a, b) match {
    case (
          Left(SigmaError.InvalidPoint(r, Secp256k1Group.DecodeError.NotOnCurve(c))),
          Left(SigmaError.InvalidPoint(s, Secp256k1Group.DecodeError.NotOnCurve(d)))
        ) =>
      r == s && c.getClass == d.getClass
    case _ => a == b
  }

  /** The whole outcome is checked before it is written. */
  private def row(name: String, proposition: CanonicalValue, proof: ByteVector, message: ByteVector, expected: Outcome): Json = {
    val actual = outcome(proposition, proof, message)
    FixtureViolation.ensure(same(actual, expected), FixtureInvariant.Sigma(expected, actual))
    Json.obj(
      "name"        -> name.asJson,
      "proposition" -> get(Cbor.encode(proposition)).toHex.asJson,
      "proof"       -> proof.toHex.asJson,
      "message"     -> message.toHex.asJson,
      "outcome"     -> wire(actual)
    )
  }

  def cases: List[Json] = {
    val w = BigInt(42)
    val pk = Secp256k1Group.base(w).bytes
    val prop = get(SigmaProp.dlog(Secp256k1Group.base(w)))
    val message = hex"7369676d61"
    val proof = get(SigmaProver.proveWith(prop, Vector(w), message, SigmaVectors.seed("refusals")))
    val good = dlogValue(pk)
    // an x with no point on the curve: the first such from 1 up, with BouncyCastle's refusal of it
    val (offCurve, noPoint) = LazyList
      .from(1)
      .map(x => ByteVector(0x02) ++ ByteVector.view(BigInt(x).toByteArray).dropWhile(_ == 0).padLeft(32))
      .map(b => b -> Secp256k1Group.decode(b))
      .collectFirst { case (b, Left(Secp256k1Group.DecodeError.NotOnCurve(cause))) => b -> Secp256k1Group.DecodeError.NotOnCurve(cause) }
      .toRight(FixtureViolation(FixtureInvariant.MissingOffCurvePoint))
      .toTry
      .get
    val zMax = proof.take(Sigma.ChallengeSize.toLong) ++ ByteVector.fill(32)(0xff)
    // secp256k1's field modulus p, big-endian
    val fieldModulus = hex"fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
    import SigmaError.{PointRole, PropositionKind, PropositionReason}
    def proposition(r: PropositionReason): Outcome = Left(SigmaError.InvalidProposition(r))
    def point(e:       Secp256k1Group.DecodeError): Outcome = Left(SigmaError.InvalidPoint(PointRole.PublicKey, e))
    def length(actual: Long): Outcome = Left(SigmaError.ProofLength(proof.size, actual))
    val identity = proposition(PropositionReason.Identity(PointRole.PublicKey))
    List(
      row("valid", good, proof, message, Right(SigmaOutcome.Accepted)),
      row("other-message", good, proof, message.reverse, Right(SigmaOutcome.Rejected)),
      row("not-an-object", CInt(5), proof, message, proposition(PropositionReason.ExpectedObject)),
      row("unknown-type", obj("type" -> text("schnorr"), "pk" -> CBytes(pk)), proof, message, proposition(PropositionReason.UnknownType)),
      row("missing-field", obj("type" -> text("dlog")), proof, message, proposition(PropositionReason.Fields(PropositionKind.Dlog, 1))),
      row(
        "extra-field",
        obj("type" -> text("dlog"), "pk" -> CBytes(pk), "k" -> CInt(1)),
        proof,
        message,
        proposition(PropositionReason.Fields(PropositionKind.Dlog, 3))
      ),
      row(
        "pk-not-bytes",
        obj("type" -> text("dlog"), "pk" -> text("02")),
        proof,
        message,
        proposition(PropositionReason.PointBytes(PointRole.PublicKey, Some(ValueKind.Text)))
      ),
      row("identity-pk", dlogValue(ByteVector.low(33)), proof, message, identity),
      row("empty-and", obj("type" -> text("and"), "children" -> array()), proof, message, proposition(PropositionReason.EmptyChildren)),
      row(
        "threshold-k-0",
        obj("type" -> text("threshold"), "k" -> CInt(0), "children" -> array(good)),
        proof,
        message,
        proposition(PropositionReason.Threshold(0, 1))
      ),
      row(
        "threshold-k-over-n",
        obj("type" -> text("threshold"), "k" -> CInt(2), "children" -> array(good)),
        proof,
        message,
        proposition(PropositionReason.Threshold(2, 1))
      ),
      row("pk-32-bytes", dlogValue(pk.drop(1)), proof, message, point(Secp256k1Group.DecodeError.Width(33, 32))),
      row("pk-prefix-05", dlogValue(ByteVector(0x05) ++ pk.drop(1)), proof, message, point(Secp256k1Group.DecodeError.InvalidPrefix(5))),
      // x is checked below the field modulus before it is decompressed (sigma.md section 1)
      row(
        "pk-x-equal-to-p",
        dlogValue(ByteVector(0x02) ++ fieldModulus),
        proof,
        message,
        point(Secp256k1Group.DecodeError.CoordinateRange)
      ),
      row("pk-off-curve", dlogValue(offCurve), proof, message, point(noPoint)),
      row("short-proof", good, proof.dropRight(1), message, length(proof.size - 1)),
      row("long-proof", good, proof :+ 0.toByte, message, length(proof.size + 1)),
      row("empty-proof", good, ByteVector.empty, message, length(0)),
      row("response-out-of-range", good, zMax, message, Left(SigmaError.ResponseOutOfRange)),
      // the proposition is decoded before the proof is read
      row("bad-proposition-and-short-proof", dlogValue(ByteVector.low(33)), proof.dropRight(1), message, identity),
      row("bad-point-and-short-proof", dlogValue(offCurve), proof.dropRight(1), message, point(noPoint))
    )
  }

  /** Our outcome on every case of a sigma vector file, in its order. */
  private def ours(file: Path): IO[List[Json]] =
    SigmaVectors
      .load(file)
      .map(_.map { c =>
        val actual = verdict(Sigma.check(c.prop, c.proof, c.message))
        FixtureViolation.ensure(actual == expected(c), FixtureInvariant.Sigma(expected(c), actual))
        wire(actual)
      })

  /** What each case of a vector file must give: its whole outcome, by the tampering it records. */
  private def expected(c: SigmaVectors.Case): Outcome = c.kind match {
    case SigmaVectors.Kind.Valid => Right(SigmaOutcome.Accepted)
    case SigmaVectors.Kind.TrailingByte | SigmaVectors.Kind.Truncated =>
      Left(SigmaError.ProofLength(Sigma.proofLength(c.prop), c.proof.size))
    case SigmaVectors.Kind.FlippedChallenge | SigmaVectors.Kind.FlippedResponse | SigmaVectors.Kind.OtherMessage =>
      Right(SigmaOutcome.Rejected)
  }

  val render: IO[String] =
    (ours(SigmaVectors.ergoPath), ours(SigmaVectors.oursPath)).mapN { (ergo, dilf4s) =>
      Json
        .obj(
          "spec"        -> "docs/specs/sigma.md".asJson,
          "version"     -> 3.asJson,
          "cases"       -> cases.asJson,
          "ergoCases"   -> ergo.asJson,
          "dilf4sCases" -> dilf4s.asJson
        )
        .spaces2 + "\n"
    }
}

object SigmaRefusalVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    SigmaRefusalVectors.render.flatMap(r => IO(Files.write(SigmaRefusalVectors.path, r.getBytes(UTF_8)))).as(ExitCode.Success)
}

object SigmaRefusalVectorsSuite extends SimpleIOSuite {
  test("committed sigma refusal vectors match the reference implementation") {
    (IO(new String(Files.readAllBytes(SigmaRefusalVectors.path), UTF_8)), SigmaRefusalVectors.render).mapN { (committed, rendered) =>
      expect(
        committed == rendered,
        s"${SigmaRefusalVectors.path} is stale; regenerate with: tools/sbt \"crypto/Test/runMain xyz.kd5ujc.crypto.sigma.SigmaRefusalVectorGen\""
      )
    }
  }
}
