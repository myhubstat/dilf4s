package xyz.kd5ujc.crypto.zk

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all._

import xyz.kd5ujc.crypto.{CryptoFixtureFailure, FixtureInvariant, FixtureViolation, WireJson}
import xyz.kd5ujc.models.zk_vectors.ZkGroth16Result
import xyz.kd5ujc.models.{crypto_errors => wire}

import io.circe.Json
import io.circe.syntax._
import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/**
 * Conformance vectors for docs/specs/zk.md sections 1 and 2, from the reference engine: the BN254 operations on
 * exact-width bytes and the SP1 Groth16 verifier, each with the outcome a conforming implementation must give.
 */
object ZkVectors {

  val path: Path = Paths.get("shared", "vectors", "zk_v3.json")

  /** A committed fixture that does not parse or decode fails generation with circe's own failure. */
  import ZkFixtures.{GethCorpus, Sp1Fixture, geth, sp1Proof}

  /** A pairing precompile's output: one, or zero; any other word is not a result. */
  private def pairingOutput(row: Int, out: ByteVector): Boolean =
    (if (out == word(1)) Some(true) else if (out == word(0)) Some(false) else None)
      .toRight(FixtureViolation(FixtureInvariant.GethPairingOutput(row)))
      .toTry
      .get

  private val engine = Bn254Engine.reference

  private def word(x: BigInt): ByteVector = Bn254.be32(x)
  private val g1: ByteVector = word(1) ++ word(2)
  private val offCurve: ByteVector = word(1) ++ word(3)
  private val nonCanonical: ByteVector = word(Bn254.P) ++ word(2)
  private val g2: ByteVector = Bn254.encodeG2(Some(Sp1Groth16.VerifyingKey.gamma))
  private val offTwist: ByteVector = g2.update(127, (g2(127) ^ 1).toByte)

  /** On the twist but outside the order-r subgroup (x = 2 + i), as Sp1Groth16Suite plants it. */
  private val nonSubgroup: ByteVector = Bn254.encodeG2(
    Some(
      Bn254.G2(
        Bn254.Fp2(2, 1),
        Bn254.Fp2(
          BigInt("7292567877523311580221095596750716176434782432868683424513645834767876293070"),
          BigInt("19659275751359636165940301690575149581329631496732780143538578556285923319774")
        )
      )
    )
  )

  /** Each row's whole outcome is checked before its kind or value is written; a mismatch fails generation. */
  private def checked[A](expected: A, actual: A, invariant: (A, A) => FixtureInvariant): A = {
    FixtureViolation.ensure(actual == expected, invariant(expected, actual))
    actual
  }

  private def point(r: Either[ZkError, ByteVector]): Json =
    r.fold(WireJson.refusal(_), p => Json.obj("point" -> p.toHex.asJson))

  private def add(name: String, a: ByteVector, b: ByteVector, expected: Either[ZkError, ByteVector]): Json =
    Json.obj(
      "name"   -> name.asJson,
      "a"      -> a.toHex.asJson,
      "b"      -> b.toHex.asJson,
      "result" -> point(checked(expected, engine.add(a, b), FixtureInvariant.ZkPoint(_, _)))
    )

  private def mul(name: String, p: ByteVector, k: ByteVector, expected: Either[ZkError, ByteVector]): Json =
    Json.obj(
      "name"   -> name.asJson,
      "point"  -> p.toHex.asJson,
      "scalar" -> k.toHex.asJson,
      "result" -> point(checked(expected, engine.mul(p, k), FixtureInvariant.ZkPoint(_, _)))
    )

  private def pairing(name: String, pairs: Vector[(ByteVector, ByteVector)], expected: Either[ZkError, Boolean]): Json =
    Json.obj(
      "name"  -> name.asJson,
      "pairs" -> pairs.map { case (a, b) => Json.obj("g1" -> a.toHex.asJson, "g2" -> b.toHex.asJson) }.asJson,
      "result" -> checked(expected, engine.pairing(pairs), FixtureInvariant.ZkPairing(_, _))
        .fold(WireJson.refusal(_), v => Json.obj("value" -> v.asJson))
    )

  private def malformed(r: ZkError.MalformedReason): Either[ZkError, Nothing] = Left(ZkError.Malformed(r))
  private def invalid(r:   ZkError.PointReason): Either[ZkError, Nothing] = Left(ZkError.InvalidPoint(r))

  def adds: List[Json] =
    geth(GethCorpus.Add).map {
      case (n, in, out) => val x = in.take(128).padRight(128); add(s"go-ethereum $n", x.take(64), x.drop(64), Right(out))
    } ++
    List(
      add("a 63-byte point", g1.drop(1), g1, malformed(ZkError.MalformedReason.Width(ZkError.Encoding.G1Point, 64, 63))),
      add("a coordinate equal to p", nonCanonical, g1, malformed(ZkError.MalformedReason.NonCanonical(ZkError.Coordinate.G1X))),
      add("a point off the curve", g1, offCurve, invalid(ZkError.PointReason.NotOnCurve(ZkError.Group.G1))),
      // both widths before either point is decoded
      add(
        "a point off the curve, then a 63-byte point",
        offCurve,
        g1.drop(1),
        malformed(ZkError.MalformedReason.Width(ZkError.Encoding.G1Point, 64, 63))
      ),
      add("the identity and G", ByteVector.low(64), g1, Right(g1))
    )

  def muls: List[Json] =
    geth(GethCorpus.Mul).map {
      case (n, in, out) => val x = in.take(96).padRight(96); mul(s"go-ethereum $n", x.take(64), x.drop(64), Right(out))
    } ++
    List(
      mul("a 31-byte scalar", g1, word(2).drop(1), malformed(ZkError.MalformedReason.Width(ZkError.Encoding.Scalar, 32, 31))),
      mul("a point off the curve", offCurve, word(2), invalid(ZkError.PointReason.NotOnCurve(ZkError.Group.G1))),
      // the scalar's width before the point is decoded
      mul(
        "a point off the curve and a 31-byte scalar",
        offCurve,
        word(2).drop(1),
        malformed(ZkError.MalformedReason.Width(ZkError.Encoding.Scalar, 32, 31))
      ),
      mul("r times G is the identity", g1, word(Bn254.R), Right(ByteVector.low(64))),
      // G has order r, so 2^256 - 1 multiplies it as its residue, 5 r below it
      mul(
        "the largest 256-bit scalar",
        g1,
        ByteVector.high(32),
        Right(Bn254.encodeG1(Bn254.mulG1(Some(Bn254.G1(1, 2)), (BigInt(1) << 256) - 1 - 5 * Bn254.R)))
      )
    )

  def pairings: List[Json] =
    geth(GethCorpus.Pairing).zipWithIndex.map {
      case ((n, in, out), row) =>
        // every row is whole pairs: a row of another width would fail generation here, not be skipped
        FixtureViolation.ensure(in.size % 192 == 0, FixtureInvariant.GethPartialPair(in.size))
        pairing(s"go-ethereum $n", in.grouped(192).map(c => c.take(64) -> c.drop(64)).toVector, Right(pairingOutput(row, out)))
    } ++
    List(
      pairing("no pairs", Vector.empty, Right(true)),
      pairing("e(G, Q) alone", Vector(g1 -> g2), Right(false)),
      pairing("e(G, Q) e(-G, Q)", Vector(g1 -> g2, Bn254.encodeG1(Bn254.negG1(Some(Bn254.G1(1, 2)))) -> g2), Right(true)),
      pairing("a G2 point off the twist", Vector(g1 -> offTwist), invalid(ZkError.PointReason.NotOnCurve(ZkError.Group.G2))),
      pairing("a G2 point outside the subgroup", Vector(g1 -> nonSubgroup), invalid(ZkError.PointReason.NotInSubgroup)),
      pairing("a G1 point off the curve", Vector(offCurve -> g2), invalid(ZkError.PointReason.NotOnCurve(ZkError.Group.G1))),
      pairing(
        "a 127-byte G2 point",
        Vector(g1 -> g2.drop(1)),
        malformed(ZkError.MalformedReason.Width(ZkError.Encoding.G2Point, 128, 127))
      ),
      // every pair's widths before any point is decoded
      pairing(
        "a G1 point off the curve, then a 127-byte G2 point",
        Vector(offCurve -> g2, g1 -> g2.drop(1)),
        malformed(ZkError.MalformedReason.Width(ZkError.Encoding.G2Point, 128, 127))
      )
    )

  // ---- SP1 Groth16

  private def flip(b:    ByteVector, i: Long): ByteVector = b.update(i, (b(i) ^ 1).toByte)
  private def setWord(b: ByteVector, i: Int, v: BigInt): ByteVector = b.patch(4L + 32L * i, word(v))
  private def wordAt(b:  ByteVector, i: Int): BigInt = BigInt(1, b.slice(4L + 32L * i, 4L + 32L * (i + 1)).toArray)

  private def groth16Result(r: Either[Groth16Error, Unit]): Json =
    r.fold(WireJson.refusal(_), _ => ZkGroth16Result.Verified.wire.asJson)

  private def sp1(
    name:         String,
    vkey:         ByteVector,
    publicValues: ByteVector,
    proofBytes:   ByteVector,
    expected:     Either[Groth16Error, Unit]
  ): Json =
    Json.obj(
      "name"         -> name.asJson,
      "programVKey"  -> vkey.toHex.asJson,
      "publicValues" -> publicValues.toHex.asJson,
      "proofBytes"   -> proofBytes.toHex.asJson,
      "result" -> groth16Result(
        checked(expected, Sp1Groth16.verify(engine)(vkey, publicValues, proofBytes), FixtureInvariant.Groth16(_, _))
      )
    )

  def sp1Groth16: List[Json] = {
    val (f, shielded) = (sp1Proof(Sp1Fixture.Premium), sp1Proof(Sp1Fixture.Shielded))
    val p = f.proofBytes
    // proof words start at word 3 (after exit code, VK root, nonce): A.x, A.y, B (4 words), C.x, C.y
    val nonSub = List(
      5 -> BigInt(1),
      6 -> BigInt(2),
      7 -> BigInt("19659275751359636165940301690575149581329631496732780143538578556285923319774"),
      8 -> BigInt("7292567877523311580221095596750716176434782432868683424513645834767876293070")
    ).foldLeft(p) { case (b, (i, v)) => setWord(b, i, v) }
    import Groth16Error.{Framing, InvalidReason, MalformedReason, Subject}
    val verified = Right(())
    val failed = Left(Groth16Error.PairingCheckFailed)
    def invalid(r:   InvalidReason) = Left(Groth16Error.InvalidProof(r))
    def curve(r:     ZkError.PointReason) = invalid(InvalidReason.Curve(ZkError.InvalidPoint(r)))
    def malformed(r: MalformedReason) = Left(Groth16Error.Malformed(r))
    def rejected(r:  Framing) = Left(Groth16Error.Rejected(r))
    val g1OffCurve = curve(ZkError.PointReason.NotOnCurve(ZkError.Group.G1))
    def curveMalformed(c: ZkError.Coordinate) = malformed(MalformedReason.Curve(ZkError.Malformed(ZkError.MalformedReason.NonCanonical(c))))
    def zeros(b:          ByteVector, words: Range): ByteVector = words.foldLeft(b)(setWord(_, _, 0))
    List(
      sp1("premium: verifies", f.vkey, f.publicValues, p, verified),
      sp1("shielded: verifies", shielded.vkey, shielded.publicValues, shielded.proofBytes, verified),
      sp1("the last proof byte flipped", f.vkey, f.publicValues, flip(p, p.size - 1), g1OffCurve),
      sp1("a public value flipped", f.vkey, flip(f.publicValues, 0), p, failed),
      sp1("another program key", flip(f.vkey, 31), f.publicValues, p, failed),
      sp1("another program's proof", shielded.vkey, shielded.publicValues, p, failed),
      sp1("a wrong selector", f.vkey, f.publicValues, flip(p, 0), rejected(Framing.Selector)),
      sp1("a non-zero exit code", f.vkey, f.publicValues, setWord(p, 0, 1), rejected(Framing.ExitCode)),
      sp1("a wrong VK root", f.vkey, f.publicValues, setWord(p, 1, wordAt(p, 1) + 1), rejected(Framing.VkRoot)),
      sp1("A off the curve", f.vkey, f.publicValues, setWord(p, 4, (wordAt(p, 4) + 1).mod(Bn254.P)), g1OffCurve),
      sp1(
        "A the identity",
        f.vkey,
        f.publicValues,
        setWord(setWord(p, 3, 0), 4, 0),
        invalid(InvalidReason.Identity(Groth16Error.ProofPoint.A))
      ),
      sp1("B outside the subgroup", f.vkey, f.publicValues, nonSub, curve(ZkError.PointReason.NotInSubgroup)),
      sp1(
        "A.x equal to p",
        f.vkey,
        f.publicValues,
        setWord(p, 3, Bn254.P),
        malformed(MalformedReason.NonCanonical(Groth16Error.ProofCoordinate.AX))
      ),
      // two faults: the points are read in the order A, B, C, each whole (its coordinates, then its curve), so an
      // earlier point off its curve is an invalid proof although a later one's coordinate is not canonical
      sp1(
        "A off the curve and B.x.imag equal to p",
        f.vkey,
        f.publicValues,
        setWord(setWord(p, 4, (wordAt(p, 4) + 1).mod(Bn254.P)), 5, Bn254.P),
        g1OffCurve
      ),
      sp1(
        "B off the curve and C.x equal to p",
        f.vkey,
        f.publicValues,
        setWord(setWord(p, 8, (wordAt(p, 8) + 1).mod(Bn254.P)), 9, Bn254.P),
        curve(ZkError.PointReason.NotOnCurve(ZkError.Group.G2))
      ),
      sp1("a program key not in Fr", ByteVector.high(32), f.publicValues, p, invalid(InvalidReason.InputNotInField(0))),
      sp1("a 31-byte program key", f.vkey.drop(1), f.publicValues, p, malformed(MalformedReason.Width(Subject.ProgramVKey, 32, 31))),
      sp1(
        "a proof one byte short",
        f.vkey,
        f.publicValues,
        p.dropRight(1),
        malformed(MalformedReason.Width(Subject.Sp1ProofBytes, 356, 355))
      ),
      // each refusal of zk.md section 2's order alone, and each pair of neighbouring steps: the earlier step's refusal
      sp1("B the identity", f.vkey, f.publicValues, zeros(p, 5 to 8), invalid(InvalidReason.Identity(Groth16Error.ProofPoint.B))),
      sp1("C the identity", f.vkey, f.publicValues, zeros(p, 9 to 10), invalid(InvalidReason.Identity(Groth16Error.ProofPoint.C))),
      sp1("a nonce not in Fr", f.vkey, f.publicValues, setWord(p, 2, Bn254.R), invalid(InvalidReason.InputNotInField(4))),
      sp1("B.x.imag equal to p", f.vkey, f.publicValues, setWord(p, 5, Bn254.P), curveMalformed(ZkError.Coordinate.G2XImag)),
      sp1("C.x equal to p", f.vkey, f.publicValues, setWord(p, 9, Bn254.P), curveMalformed(ZkError.Coordinate.G1X)),
      sp1(
        "B the identity and A.x equal to p",
        f.vkey,
        f.publicValues,
        setWord(zeros(p, 5 to 8), 3, Bn254.P),
        invalid(InvalidReason.Identity(Groth16Error.ProofPoint.B))
      ),
      sp1(
        "A.x equal to p and a program key not in Fr",
        ByteVector.high(32),
        f.publicValues,
        setWord(p, 3, Bn254.P),
        malformed(MalformedReason.NonCanonical(Groth16Error.ProofCoordinate.AX))
      ),
      sp1(
        "a program key not in Fr and B.x.imag equal to p",
        ByteVector.high(32),
        f.publicValues,
        setWord(p, 5, Bn254.P),
        invalid(InvalidReason.InputNotInField(0))
      ),
      // SP1's framing, checked after both widths and before the Groth16 order: the selector, the exit code, the VK root
      sp1(
        "a 31-byte program key and a proof one byte short",
        f.vkey.drop(1),
        f.publicValues,
        p.dropRight(1),
        malformed(MalformedReason.Width(Subject.ProgramVKey, 32, 31))
      ),
      sp1(
        "a proof one byte short with a wrong selector",
        f.vkey,
        f.publicValues,
        flip(p, 0).dropRight(1),
        malformed(MalformedReason.Width(Subject.Sp1ProofBytes, 356, 355))
      ),
      sp1("a wrong selector and a non-zero exit code", f.vkey, f.publicValues, setWord(flip(p, 0), 0, 1), rejected(Framing.Selector)),
      sp1(
        "a non-zero exit code and a wrong VK root",
        f.vkey,
        f.publicValues,
        setWord(setWord(p, 0, 1), 1, wordAt(p, 1) + 1),
        rejected(Framing.ExitCode)
      ),
      sp1(
        "a wrong VK root and A the identity",
        f.vkey,
        f.publicValues,
        setWord(zeros(p, 3 to 4), 1, wordAt(p, 1) + 1),
        rejected(Framing.VkRoot)
      )
    )
  }

  // ---- Groth16 under a key given as its points

  /** A verifying key as its encoded points: `ic` holds IC_0, then one point per public input. */
  final private case class KeyBytes(alpha: ByteVector, beta: ByteVector, gamma: ByteVector, delta: ByteVector, ic: Vector[ByteVector]) {

    /** Every point with its place, in the order a key is built (zk.md section 2): alpha, beta, gamma, delta, then IC. */
    def points: Vector[(wire.Groth16KeyPoint, Option[Long], ByteVector)] =
      Vector(
        (wire.Groth16KeyPoint.Alpha, None, alpha),
        (wire.Groth16KeyPoint.Beta, None, beta),
        (wire.Groth16KeyPoint.Gamma, None, gamma),
        (wire.Groth16KeyPoint.Delta, None, delta)
      ) ++ ic.zipWithIndex.map { case (p, i) => (wire.Groth16KeyPoint.Ic, Some(i.toLong), p) }

    def json: Json =
      Json.obj(
        "alpha" -> alpha.toHex.asJson,
        "beta"  -> beta.toHex.asJson,
        "gamma" -> gamma.toHex.asJson,
        "delta" -> delta.toHex.asJson,
        "ic"    -> ic.map(_.toHex).asJson
      )
  }

  /**
   * What a row expects: the reference's own outcome, or the refusal of a key whose points the reference's typed key
   * cannot hold (one is of the wrong width, or the identity, which no [[Bn254.G1]] or [[Bn254.G2]] is), by the spec's
   * key order.
   */
  private enum KeyedExpected {
    case ByReference(outcome: Either[Groth16Error, Unit])
    case HeldByType(refusal: wire.Groth16Error)
  }

  /** Whether a key's point, which must decode, is the identity. */
  private def isIdentity(point: wire.Groth16KeyPoint, b: ByteVector): Boolean = {
    val decoded = point match {
      case wire.Groth16KeyPoint.Alpha | wire.Groth16KeyPoint.Ic                                => Bn254.decodeG1(b).map(_.isEmpty)
      case wire.Groth16KeyPoint.Beta | wire.Groth16KeyPoint.Gamma | wire.Groth16KeyPoint.Delta => Bn254.decodeG2(b).map(_.isEmpty)
    }
    decoded.leftMap(CryptoFixtureFailure(_)).toTry.get
  }

  /** A key point's `Width` refusal, if it is not its width: 64 bytes for a G1 point (alpha, each IC point), 128 for G2. */
  private def wrongWidth(place: (wire.Groth16KeyPoint, Option[Long], ByteVector)): Option[wire.Groth16Error] = {
    val (point, index, b) = place
    val (expected, subject) = point match {
      case wire.Groth16KeyPoint.Alpha => (64L, wire.Groth16Subject.Alpha)
      case wire.Groth16KeyPoint.Beta  => (128L, wire.Groth16Subject.Beta)
      case wire.Groth16KeyPoint.Gamma => (128L, wire.Groth16Subject.Gamma)
      case wire.Groth16KeyPoint.Delta => (128L, wire.Groth16Subject.Delta)
      case wire.Groth16KeyPoint.Ic    => (64L, wire.Groth16Subject.Ic)
    }
    Option.when(b.size != expected)(wire.Groth16Error.Malformed(wire.Groth16MalformedReason.Width(subject, index, expected, b.size)))
  }

  /**
   * The spec's key order (zk.md section 2), for a key the reference cannot hold: every point's width in field order,
   * then an empty IC, then the first identity among the points in order.
   */
  private def keyOrder(k: KeyBytes): Option[wire.Groth16Error] =
    k.points.view
      .flatMap(wrongWidth)
      .headOption
      .orElse(Option.when(k.ic.isEmpty)(wire.Groth16Error.Malformed(wire.Groth16MalformedReason.EmptyIc)))
      .orElse(k.points.collectFirst {
        case (point, index, b) if isIdentity(point, b) =>
          wire.Groth16Error.Malformed(wire.Groth16MalformedReason.KeyIdentity(point, index))
      })

  /** The reference's key: every point a typed point, so a row whose key holds the identity is not one it runs. */
  private def referenceKey(k: KeyBytes): Either[Groth16Error, Groth16VerifyingKey] = {
    def point[P](place: (wire.Groth16KeyPoint, Option[Long], ByteVector), decode: ByteVector => Either[ZkError, Option[P]]): P =
      decode(place._3)
        .leftMap(CryptoFixtureFailure(_))
        .flatMap(_.toRight(FixtureViolation(FixtureInvariant.Groth16KeyIdentity(place._1, place._2))))
        .toTry
        .get
    val ps = k.points
    Groth16VerifyingKey.from(
      point(ps(0), Bn254.decodeG1),
      point(ps(1), Bn254.decodeG2),
      point(ps(2), Bn254.decodeG2),
      point(ps(3), Bn254.decodeG2),
      ps.drop(4).map(point(_, Bn254.decodeG1))
    )
  }

  /** A `groth16` row: its name, key, proof and inputs, and what it expects. */
  final private case class Keyed(name: String, key: KeyBytes, proof: ByteVector, inputs: Vector[ByteVector], expected: KeyedExpected)

  private def keyed(row: Keyed): Json = {
    val Keyed(name, key, proof, inputs, expected) = row
    val result = expected match {
      case KeyedExpected.ByReference(outcome) =>
        val actual = referenceKey(key).flatMap(Groth16.verify(engine)(_, proof, inputs.map(i => BigInt(1, i.toArray))))
        groth16Result(checked(outcome, actual, FixtureInvariant.Groth16(_, _)))
      case KeyedExpected.HeldByType(refusal) =>
        FixtureViolation.ensure(
          key.points.exists(wrongWidth(_).isDefined) || key.points.exists(place => isIdentity(place._1, place._3)),
          FixtureInvariant.Groth16KeyOrder(refusal, None)
        )
        val actual = keyOrder(key)
        FixtureViolation.ensure(actual.contains(refusal), FixtureInvariant.Groth16KeyOrder(refusal, actual))
        WireJson.viewRefusal(refusal)
    }
    Json.obj(
      "name"   -> name.asJson,
      "key"    -> key.json,
      "proof"  -> proof.toHex.asJson,
      "inputs" -> inputs.map(_.toHex).asJson,
      "result" -> result
    )
  }

  /**
   * Groth16 under a key a caller builds (zk.md section 2): SP1's key and its premium proof, with the inputs SP1's framing
   * would give, tampered where the framing cannot reach: the inputs' count, an input outside `[0, r)` at any position,
   * and the key's own refusals. The reference's keys are typed points, which hold neither a wrong width nor the
   * identity, so it runs every row but the `HeldByType` ones, whose refusal is the spec's key order: Rust's,
   * TypeScript's and Python's key builders give it.
   */
  private def keyedRows: List[Keyed] = {
    import Groth16Error.{InvalidReason, MalformedReason}
    import KeyedExpected.{ByReference, HeldByType}
    val f = sp1Proof(Sp1Fixture.Premium)
    val vk = Sp1Groth16.VerifyingKey
    val key = KeyBytes(vk.alphaBytes, vk.betaBytes, vk.gammaBytes, vk.deltaBytes, vk.ic.indices.toVector.map(vk.icBytes))
    val framed = f.proofBytes
    val proof = framed.drop(4L + 32L * 3)
    def header(i: Int): ByteVector = framed.slice(4L + 32L * i, 4L + 32L * (i + 1))
    val inputs = Vector(f.vkey, word(Sp1Groth16.hashPublicValues(f.publicValues)), header(0), header(1), header(2))
    def proofWord(i: Int, v: BigInt): ByteVector = proof.patch(32L * i, word(v))
    val (g1Identity, g2Identity, notInFr) = (ByteVector.low(64), ByteVector.low(128), word(Bn254.R))
    def malformed(r: MalformedReason) = ByReference(Left(Groth16Error.Malformed(r)))
    def keyIdentity(point: wire.Groth16KeyPoint, index: Option[Long] = None) =
      HeldByType(wire.Groth16Error.Malformed(wire.Groth16MalformedReason.KeyIdentity(point, index)))
    def wrongWidth(subject: wire.Groth16Subject, index: Option[Long], expected: Long, actual: Long) =
      HeldByType(wire.Groth16Error.Malformed(wire.Groth16MalformedReason.Width(subject, index, expected, actual)))
    val count = malformed(MalformedReason.InputCount(5, 4))
    List(
      Keyed("SP1's key, the premium proof and its five inputs: verifies", key, proof, inputs, ByReference(Right(()))),
      Keyed("four inputs", key, proof, inputs.take(4), count),
      Keyed("six inputs", key, proof, inputs :+ word(0), malformed(MalformedReason.InputCount(5, 6))),
      Keyed(
        "four inputs and A.x equal to p: A's coordinates first",
        key,
        proofWord(0, Bn254.P),
        inputs.take(4),
        malformed(MalformedReason.NonCanonical(Groth16Error.ProofCoordinate.AX))
      ),
      Keyed("four inputs, the first not in Fr: the count first", key, proof, notInFr +: inputs.slice(1, 4), count),
      Keyed("four inputs and B.x.imag equal to p: the count first", key, proofWord(2, Bn254.P), inputs.take(4), count),
      Keyed(
        "input 2 not in Fr",
        key,
        proof,
        inputs.updated(2, notInFr),
        ByReference(Left(Groth16Error.InvalidProof(InvalidReason.InputNotInField(2))))
      ),
      Keyed(
        "inputs 1 and 3 not in Fr: the first by its position",
        key,
        proof,
        inputs.updated(1, notInFr).updated(3, notInFr),
        ByReference(Left(Groth16Error.InvalidProof(InvalidReason.InputNotInField(1))))
      ),
      Keyed("an empty IC", key.copy(ic = Vector.empty), proof, inputs, malformed(MalformedReason.EmptyIc)),
      Keyed("alpha the identity", key.copy(alpha = g1Identity), proof, inputs, keyIdentity(wire.Groth16KeyPoint.Alpha)),
      Keyed("delta the identity", key.copy(delta = g2Identity), proof, inputs, keyIdentity(wire.Groth16KeyPoint.Delta)),
      Keyed(
        "IC_3 the identity",
        key.copy(ic = key.ic.updated(3, g1Identity)),
        proof,
        inputs,
        keyIdentity(wire.Groth16KeyPoint.Ic, Some(3L))
      ),
      Keyed(
        "an empty IC and alpha the identity: the IC first",
        key.copy(alpha = g1Identity, ic = Vector.empty),
        proof,
        inputs,
        HeldByType(wire.Groth16Error.Malformed(wire.Groth16MalformedReason.EmptyIc))
      ),
      Keyed(
        "beta and IC_0 the identity: beta first",
        key.copy(beta = g2Identity, ic = key.ic.updated(0, g1Identity)),
        proof,
        inputs,
        keyIdentity(wire.Groth16KeyPoint.Beta)
      ),
      Keyed(
        "an empty IC and alpha 63 bytes: alpha's width first",
        key.copy(alpha = key.alpha.take(63), ic = Vector.empty),
        proof,
        inputs,
        wrongWidth(wire.Groth16Subject.Alpha, None, 64, 63)
      ),
      Keyed(
        "IC_2 65 bytes and alpha the identity: every width first",
        key.copy(alpha = g1Identity, ic = key.ic.updated(2, key.ic(2) :+ 0.toByte)),
        proof,
        inputs,
        wrongWidth(wire.Groth16Subject.Ic, Some(2L), 64, 65)
      ),
      Keyed(
        "delta 127 bytes and IC_1 63 bytes: delta first",
        key.copy(delta = key.delta.take(127), ic = key.ic.updated(1, key.ic(1).take(63))),
        proof,
        inputs,
        wrongWidth(wire.Groth16Subject.Delta, None, 128, 127)
      )
    )
  }

  def groth16Keyed: List[Json] = keyedRows.map(keyed)

  /**
   * The `groth16` rows the reference does not run, each with the refusal the spec's key order gives: their keys hold a
   * point of the wrong width or the identity, which the reference's typed points cannot.
   */
  def heldByType: List[(String, wire.Groth16Error)] =
    keyedRows.collect { case Keyed(name, _, _, _, KeyedExpected.HeldByType(r)) => name -> r }

  /** The `groth16` rows the reference runs, by name: each outcome the reference's own. */
  def byReference: List[String] =
    keyedRows.collect { case Keyed(name, _, _, _, KeyedExpected.ByReference(_)) => name }

  def render: String =
    Json
      .obj(
        "spec"    -> "docs/specs/zk.md".asJson,
        "version" -> 3.asJson,
        "source" -> "go-ethereum EIP-196/197 precompile vectors and metakit's SP1 v6.1.0 proofs (docs/test-vectors/zk), with dilf4s's own malformed and invalid inputs (ZkVectors)".asJson,
        "add"        -> adds.asJson,
        "mul"        -> muls.asJson,
        "pairing"    -> pairings.asJson,
        "sp1Groth16" -> sp1Groth16.asJson,
        "groth16"    -> groth16Keyed.asJson
      )
      .spaces2 + "\n"
}

object ZkVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    IO.blocking(Files.write(ZkVectors.path, ZkVectors.render.getBytes(UTF_8))).as(ExitCode.Success)
}

object ZkVectorsSuite extends SimpleIOSuite {
  pureTest("the reference runs exactly nine groth16 rows; the eight whose key it cannot hold follow the key order") {
    import xyz.kd5ujc.models.crypto_errors.{Groth16Error => W, Groth16KeyPoint => P, Groth16MalformedReason => R, Groth16Subject => S}
    def identity(p: P, i: Option[Long] = scala.None): W = W.Malformed(R.KeyIdentity(p, i))
    expect
      .same(
        List(
          "alpha the identity"                                      -> identity(P.Alpha),
          "delta the identity"                                      -> identity(P.Delta),
          "IC_3 the identity"                                       -> identity(P.Ic, Some(3L)),
          "an empty IC and alpha the identity: the IC first"        -> W.Malformed(R.EmptyIc),
          "beta and IC_0 the identity: beta first"                  -> identity(P.Beta),
          "an empty IC and alpha 63 bytes: alpha's width first"     -> W.Malformed(R.Width(S.Alpha, None, 64L, 63L)),
          "IC_2 65 bytes and alpha the identity: every width first" -> W.Malformed(R.Width(S.Ic, Some(2L), 64L, 65L)),
          "delta 127 bytes and IC_1 63 bytes: delta first"          -> W.Malformed(R.Width(S.Delta, None, 128L, 127L))
        ),
        ZkVectors.heldByType
      )
      .and(
        expect.same(
          List(
            "SP1's key, the premium proof and its five inputs: verifies",
            "four inputs",
            "six inputs",
            "four inputs and A.x equal to p: A's coordinates first",
            "four inputs, the first not in Fr: the count first",
            "four inputs and B.x.imag equal to p: the count first",
            "input 2 not in Fr",
            "inputs 1 and 3 not in Fr: the first by its position",
            "an empty IC"
          ),
          ZkVectors.byReference
        )
      )
  }

  test("committed zk vectors match the reference implementation") {
    IO.blocking(new String(Files.readAllBytes(ZkVectors.path), UTF_8)).map { committed =>
      expect(
        committed == ZkVectors.render,
        s"${ZkVectors.path} is stale; regenerate with: tools/sbt \"crypto/Test/runMain xyz.kd5ujc.crypto.zk.ZkVectorGen\""
      )
    }
  }
}
