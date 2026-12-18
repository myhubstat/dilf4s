package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8

import cats.Show
import cats.effect.std.SecureRandom
import cats.effect.{IO, Resource}
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalValue, ValueKind}
import xyz.kd5ujc.crypto.bls.Bls12381
import xyz.kd5ujc.crypto.sigma.{Secp256k1Group, SigmaError, SigmaProp, SigmaProver}
import xyz.kd5ujc.crypto.signing._
import xyz.kd5ujc.crypto.zk.{Bn254Engine, Groth16Error, Sp1Groth16, ZkError}
import xyz.kd5ujc.test.fixture

import io.circe.Json
import org.scalacheck.Gen
import scodec.bits.{ByteVector, hex}
import weaver.scalacheck.Checkers
import weaver.{Expectations, IOSuite}

object CryptoOpsSuite extends IOSuite with Checkers {

  final case class Backends(jlvm: Jlvm, ops: CryptoOps, secp: Secp256k1, bls: Bls12381, random: SecureRandom[IO])
  type Res = Backends
  def sharedResource: Resource[IO, Backends] =
    Resource.eval(
      (Jlvm.load[IO], CryptoOps.load[IO], Secp256k1.load[IO], Bls12381.load[IO], SecureRandom.javaSecuritySecureRandom[IO])
        .mapN(Backends.apply)
    )

  /**
   * Schedule v3's operation costs without its input and result charges, for the tests that compare what operations
   * charge: the inputs' and the result's charges (IoChargesSuite, and the vectors) only add to them.
   */
  private val OpsOnly = Config(schedule = GasSchedule.V3.copy(io = None))

  private def seed(n: Int): ByteVector = ByteVector.fill(32)(n.toByte)
  private val message = ByteVector("transfer 10 to bob".getBytes("UTF-8"))
  private val other = ByteVector("transfer 99 to eve".getBytes("UTF-8"))

  private def verify(jlvm: Jlvm, op: Op, pk: CanonicalValue, msg: ByteVector, sig: ByteVector): Either[JlvmError, CanonicalValue] = {
    val program = Program.from(Expr.Apply(op, Vector("pk", "msg", "sig").map(k => Expr.Var(VarRef.Data(Vector(k)), None)))).toOption.get
    val data = CanonicalValue.map(List("pk" -> pk, "msg" -> CBytes(msg), "sig" -> CBytes(sig))).toOption.get
    jlvm.evaluate(program, data, Map.empty, Config()).result
  }

  private def signingRefusal(op: Op)(e: CryptoError): Either[JlvmError, CanonicalValue] =
    Left(JlvmError.Crypto(op, JlvmError.CryptoReason.Refused(CryptoCause.Signing(e))))
  private def sigmaRefusal(op: Op)(e: SigmaError): Either[JlvmError, CanonicalValue] =
    Left(JlvmError.Crypto(op, JlvmError.CryptoReason.Refused(CryptoCause.Sigma(e))))

  /**
   * A good signature verifies; another message gives false; a signature a byte short is refused by its exact width,
   * and a number in the key's place by its kind.
   */
  private def scheme(jlvm: Jlvm, op: Op, scheme: CryptoError.Scheme, pk: ByteVector, sig: ByteVector, msg: ByteVector = message) =
    expect
      .same(Right(True), verify(jlvm, op, CBytes(pk), msg, sig))
      .and(expect.same(Right(False), verify(jlvm, op, CBytes(pk), other, sig)))
      .and(
        expect.same(
          signingRefusal(op)(
            CryptoError.InvalidEncoding(CryptoError.Subject.Signature(scheme), CryptoError.EncodingReason.Length(sig.size, sig.size - 1))
          ),
          verify(jlvm, op, CBytes(pk), msg, sig.dropRight(1))
        )
      )
      .and(
        expect.same(
          Left(JlvmError.Type(op, JlvmError.TypeReason.Expected(Vector(ValueKind.Bytes), ValueKind.Int))),
          verify(jlvm, op, CInt(1), msg, sig)
        )
      )

  test("a Crypto error names the typed refusal it wraps; the operation's own shape checks name none") { b =>
    IO {
      def cause(r: Either[JlvmError, CanonicalValue]): Option[CryptoCause] = r match {
        case Left(e: JlvmError.Crypto) => e.cause
        case _                         => None
      }
      val shortKey = verify(b.jlvm, Op.Ed25519Verify, CBytes(ByteVector.fill(31)(1)), message, ByteVector.fill(64)(0))
      val badPoint = verify(b.jlvm, Op.SchnorrVerify, CBytes(ByteVector.fill(33)(9)), message, ByteVector.fill(56)(0))
      val badG1 = b.ops(Op.Bn254Add, Vector(CBytes(ByteVector.fill(64)(1)), CBytes(ByteVector.fill(64)(0))))
      val shortG1 = b.ops(Op.Bn254Add, Vector(CBytes(ByteVector.fill(63)(0)), CBytes(ByteVector.fill(64)(0))))
      expect
        .same(
          signingRefusal(Op.Ed25519Verify)(
            CryptoError
              .InvalidEncoding(CryptoError.Subject.VerifyingKey(CryptoError.Scheme.Ed25519), CryptoError.EncodingReason.Length(32, 31))
          ),
          shortKey
        )
        .and(
          expect.same(
            Some(CryptoCause.Sigma(SigmaError.InvalidPoint(SigmaError.PointRole.PublicKey, Secp256k1Group.DecodeError.InvalidPrefix(9)))),
            cause(badPoint)
          )
        )
        .and(
          expect.same(
            Some(
              Left(
                JlvmError.Crypto(
                  Op.Bn254Add,
                  JlvmError.CryptoReason
                    .Refused(CryptoCause.Zk(ZkError.InvalidPoint(ZkError.PointReason.NotOnCurve(ZkError.Group.G1))), JlvmError.Role.Sum)
                )
              )
            ),
            badG1
          )
        )
        .and(expect.same(Some(Left(JlvmError.Crypto(Op.Bn254Add, JlvmError.CryptoReason.ByteWidth(JlvmError.Role.A, 64, 63)))), shortG1))
    }
  }

  test("ed25519_verify") { b =>
    IO {
      val kp = Ed25519.seedDerivation.fromSeed(seed(1)).toOption.get
      scheme(
        b.jlvm,
        Op.Ed25519Verify,
        CryptoError.Scheme.Ed25519,
        kp.verifying.bytes,
        Ed25519.signer.sign(kp.signing, message).fixture.bytes
      )
    }
  }

  test("ed25519_verify_strict") { b =>
    IO {
      val kp = Ed25519.seedDerivation.fromSeed(seed(1)).toOption.get
      scheme(
        b.jlvm,
        Op.Ed25519VerifyStrict,
        CryptoError.Scheme.Ed25519,
        kp.verifying.bytes,
        Ed25519.signer.sign(kp.signing, message).fixture.bytes
      )
    }
  }

  test("ed25519_verify_strict refuses what only ZIP-215 accepts: S = 0 under the all-zero (small-order) key") { b =>
    IO {
      val (key, sig) = (CBytes(ByteVector.low(32)), CBytes(ByteVector.low(64)))
      expect
        .same(Some(Right(CBool(true))), b.ops(Op.Ed25519Verify, Vector(key, CBytes(message), sig)))
        .and(expect.same(Some(Right(CBool(false))), b.ops(Op.Ed25519VerifyStrict, Vector(key, CBytes(message), sig))))
    }
  }

  test("secp256k1_verify (ECDSA over SHA-256 of the message)") { b =>
    IO {
      val kp = b.secp.ecdsaSeedDerivation.fromSeed(seed(2)).toOption.get
      scheme(
        b.jlvm,
        Op.Secp256k1Verify,
        CryptoError.Scheme.Secp256k1Ecdsa,
        kp.verifying.bytes,
        b.secp.ecdsaSigner.sign(kp.signing, message).fixture.bytes
      )
    }
  }

  test("bip340_verify takes exactly 32-byte messages") { b =>
    IO {
      val kp = b.secp.bip340SeedDerivation.fromSeed(seed(3)).toOption.get
      val m32 = ByteVector.fill(32)(7)
      val sig = b.secp.bip340SignWithAux(kp.signing, Message32.from(m32).toOption.get, ByteVector.fill(32)(0)).toOption.get
      expect
        .same(Right(True), verify(b.jlvm, Op.Bip340Verify, CBytes(kp.verifying.bytes), m32, sig.bytes))
        .and(expect.same(Right(False), verify(b.jlvm, Op.Bip340Verify, CBytes(kp.verifying.bytes), ByteVector.fill(32)(8), sig.bytes)))
        .and(
          expect.same(
            signingRefusal(Op.Bip340Verify)(
              CryptoError.InvalidEncoding(CryptoError.Subject.Bip340Message, CryptoError.EncodingReason.Length(32, message.size))
            ),
            verify(b.jlvm, Op.Bip340Verify, CBytes(kp.verifying.bytes), message, sig.bytes)
          )
        )
    }
  }

  test("bls_verify and bls_aggregate_verify") { b =>
    IO {
      val kps = List(4, 5, 6).map(n => b.bls.seedDerivation.fromSeed(seed(n)).toOption.get)
      val sigs = kps.map(kp => b.bls.sign(kp.signing, message).toOption.get)
      val agg = b.bls.aggregate(sigs).toOption.get
      val keys = CanonicalValue.array(kps.map(kp => CBytes(kp.verifying.bytes): CanonicalValue).toVector).toOption.get
      scheme(b.jlvm, Op.BlsVerify, CryptoError.Scheme.Bls, kps.head.verifying.bytes, sigs.head.bytes)
        .and(expect.same(Right(True), verify(b.jlvm, Op.BlsAggregateVerify, keys, message, agg.bytes)))
        .and(expect.same(Right(False), verify(b.jlvm, Op.BlsAggregateVerify, keys, other, agg.bytes)))
        .and(
          expect.same(
            signingRefusal(Op.BlsAggregateVerify)(
              CryptoError.InvalidEncoding(CryptoError.Subject.Signature(CryptoError.Scheme.Bls), CryptoError.EncodingReason.Length(96, 95))
            ),
            verify(b.jlvm, Op.BlsAggregateVerify, keys, message, agg.bytes.dropRight(1))
          )
        )
    }
  }

  test("a multisig: at least two of three keys signed") { b =>
    IO {
      val kps = List(7, 8, 9).map(n => Ed25519.seedDerivation.fromSeed(seed(n)).toOption.get)
      val sigs = kps.map(kp => Ed25519.signer.sign(kp.signing, message).fixture)
      def entry(i: Int, signed: Boolean): CanonicalValue =
        CanonicalValue
          .map(List("pk" -> CBytes(kps(i).verifying.bytes), "sig" -> CBytes(if (signed) sigs(i).bytes else ByteVector.fill(64)(0))))
          .toOption
          .get
      val program = Parser
        .parse(
          """{"some": [{"var": "signers"},
            |  {"ed25519_verify": [{"var": "$current.pk"}, {"var": "msg"}, {"var": "$current.sig"}]}, 2]}""".stripMargin
        )
        .toOption
        .get
      def run(signed: List[Boolean]) = {
        val data = CanonicalValue
          .map(
            List(
              "msg"     -> CBytes(message),
              "signers" -> CanonicalValue.array(signed.zipWithIndex.map { case (s, i) => entry(i, s) }.toVector).toOption.get
            )
          )
          .toOption
          .get
        b.jlvm.evaluate(program, data, Map.empty, Config()).result
      }
      expect
        .same(Right(True), run(List(true, false, true)))
        .and(expect.same(Right(False), run(List(true, false, false))))
    }
  }

  test("the BN254 family is reachable from programs: e(P, Q) * e(-P, Q) = 1, priced the same in either form") { b =>
    IO {
      val g1 = "0x" + "00" * 31 + "01" + "00" * 31 + "02"
      val neg = "0x" + "00" * 31 + "01" + "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45"
      val g2 = "0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2" +
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed" +
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b" +
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
      def run(json: String) = b.jlvm.evaluate(Parser.parse(json).toOption.get, CNull, Map.empty, OpsOnly)
      val separate = run(s"""{"bn254_pairing": [["$g1", "$g2"], ["$neg", "$g2"]]}""")
      val single = run(s"""{"bn254_pairing": [[["$g1", "$g2"], ["$neg", "$g2"]]]}""")
      expect
        .same(Right(True), separate.result)
        .and(expect.same(Right(True), single.result))
        // the forms differ by one array node of two items: a unit of weight at the pairing's rate, and its own charges
        .and(
          expect(
            math.abs(separate.gasUsed.value - single.gasUsed.value) <=
              GasSchedule.V3.cost(Op.Bn254Pairing).perUnit.value + GasSchedule.V3.literal.value + 2 * GasSchedule.V3.element.value,
            s"${separate.gasUsed} vs ${single.gasUsed}"
          )
        )
    }
  }

  // ---- sigma protocols (docs/specs/sigma.md)

  private def run(jlvm: Jlvm, program: String, data: String, env: Map[String, CanonicalValue] = Map.empty): Outcome =
    jlvm.evaluate(
      JlvmFixtureFailure.value(Parser.parse(program)),
      JlvmFixtureFailure.value(JsonSurface.parse(data)),
      env,
      OpsOnly
    )

  private def key(pk: xyz.kd5ujc.crypto.sigma.GroupElement): SigmaProp = JlvmFixtureFailure.value(SigmaProp.dlog(pk))
  private def tuple(
    g: xyz.kd5ujc.crypto.sigma.GroupElement,
    h: xyz.kd5ujc.crypto.sigma.GroupElement,
    u: xyz.kd5ujc.crypto.sigma.GroupElement,
    v: xyz.kd5ujc.crypto.sigma.GroupElement
  ): SigmaProp = JlvmFixtureFailure.value(SigmaProp.dhTuple(g, h, u, v))

  private def h(b:  ByteVector): String = "\"0x" + b.toHex + "\""
  private def pk(w: BigInt): ByteVector = Secp256k1Group.base(w).bytes

  private def prove(
    r:       SecureRandom[IO],
    prop:    Either[SigmaError, SigmaProp],
    secrets: Vector[BigInt],
    message: ByteVector
  ): IO[ByteVector] =
    IO.fromEither(prop.leftMap(JlvmFixtureFailure(_)))
      .flatMap(p => SigmaProver.prove[IO](p, secrets, message)(using summon, r))
      .flatMap(e => e.leftMap(SigmaProver.Failure(_)).liftTo[IO])

  test("schnorr_verify: Ergo's P2PK known-answer vector, through a program") { b =>
    IO {
      val program = """{"schnorr_verify": [{"var": "pk"}, {"var": "msg"}, {"var": "sig"}]}"""
      val data = (sig: String) => s"""{"pk": "0x03cb0d49e4eae7e57059a3da8ac52626d26fc11330af8fb093fa597d8b93deb7b1",
           | "msg": "0x1dc01772ee0171f5f614c673e3c7fa1107a8cf727bdf5a6dadb379e93c0d1d00", "sig": "$sig"}""".stripMargin
      val sig = "0xbcb866ba434d5c77869ddcbc3f09ddd62dd2d2539bf99076674d1ae0c32338ea95581fdc18a3b66789904938ac641eba1a66d234070207a2"
      expect
        .same(Right(True), run(b.jlvm, program, data(sig)).result)
        .and(
          expect.same(sigmaRefusal(Op.SchnorrVerify)(SigmaError.ProofLength(56, 55)), run(b.jlvm, program, data(sig.dropRight(2))).result)
        )
    }
  }

  test("a ring signature built in the program: any member signs, nobody else can") { b =>
    val ws = Vector(BigInt(101), BigInt(202), BigInt(303))
    val message = ByteVector("rotate the oracle key".getBytes("UTF-8"))
    val ring = SigmaProp.or(ws.map(w => key(Secp256k1Group.base(w))))
    val program =
      """{"sigma_verify": [{"type": "or", "children": {"map": [{"var": "ring"}, {"type": "dlog", "pk": {"var": "$current"}}]}},
        |  {"var": "proof"}, {"var": "msg"}]}""".stripMargin
    def data(proof: ByteVector) = s"""{"ring": [${ws.map(w => h(pk(w))).mkString(", ")}], "proof": ${h(proof)}, "msg": ${h(message)}}"""
    (prove(b.random, ring, Vector(ws(1)), message), prove(b.random, ring, Vector(BigInt(404)), message).attempt).mapN { (proof, outsider) =>
      expect
        .same(Right(True), run(b.jlvm, program, data(proof)).result)
        // a non-member cannot prove
        .and(expect.same(Left(SigmaProver.Failure(SigmaProver.Error.UnsatisfiedProposition)): Either[Throwable, ByteVector], outsider))
        .and(expect.same(Right(False), run(b.jlvm, program, data(proof.update(30, (proof(30) ^ 1).toByte))).result))
        .and(expect(run(b.jlvm, program, data(proof)).gasUsed.value > 100000L, "three leaves are priced"))
    }
  }

  test("Ergo's atomic swap: Bob claims with the preimage before the deadline, Alice refunds after it") { b =>
    // anyOf(HEIGHT > deadline && pkA, pkB && blake2b256(secret) == hx): the program reduces the boolean parts and
    // verifies the sigma statement that remains (docs/specs/sigma.md section 3)
    val (alice, bob) = (BigInt(5551), BigInt(7772))
    val preimage = ByteVector("the swap secret".getBytes("UTF-8"))
    val hx = xyz.kd5ujc.core.hash.Hasher[xyz.kd5ujc.core.hash.Blake2b256].digest(preimage).bytes
    val message = ByteVector.fill(32)(9)
    val program =
      """{"let": [{"refund": {">": [{"var": "$height"}, {"var": "deadline"}]},
        |           "claim": {"==": [{"blake2b256": {"var": "secret"}}, {"var": "hx"}]}},
        |  {"and": [{"or": [{"var": "$refund"}, {"var": "$claim"}]},
        |    {"sigma_verify": [
        |      {"if": [{"and": [{"var": "$refund"}, {"var": "$claim"}]},
        |                {"type": "or", "children": [{"type": "dlog", "pk": {"var": "alice"}}, {"type": "dlog", "pk": {"var": "bob"}}]},
        |              {"var": "$refund"}, {"type": "dlog", "pk": {"var": "alice"}},
        |              {"type": "dlog", "pk": {"var": "bob"}}]},
        |      {"var": "proof"}, {"var": "msg"}]}]}]}""".stripMargin
    def data(secret: ByteVector, proof: ByteVector) =
      s"""{"deadline": 100, "hx": ${h(hx)}, "secret": ${h(secret)}, "alice": ${h(pk(alice))}, "bob": ${h(pk(bob))},
         | "proof": ${h(proof)}, "msg": ${h(message)}}""".stripMargin
    def at(height: Int) = Map("height" -> (CInt(height): CanonicalValue))
    (
      prove(b.random, Right(key(Secp256k1Group.base(bob))), Vector(bob), message),
      prove(b.random, Right(key(Secp256k1Group.base(alice))), Vector(alice), message)
    ).mapN { (bobs, alices) =>
      expect
        .same(Right(True), run(b.jlvm, program, data(preimage, bobs), at(50)).result)
        .and(expect.same(Right(False), run(b.jlvm, program, data(ByteVector.empty, bobs), at(50)).result))
        .and(expect.same(Right(True), run(b.jlvm, program, data(ByteVector.empty, alices), at(150)).result))
        .and(expect.same(Right(False), run(b.jlvm, program, data(ByteVector.empty, bobs), at(150)).result))
    }
  }

  test("ZeroJoin's half-mix contract: Bob mixes into two equal outputs, hiding which one is Alice's") { b =>
    // Ergo's MixExampleSpecification, halfMixScript: two outputs of the half-mix's value, both locked by the
    // full-mix script, holding (c1, c2) and (c2, c1); and proveDHTuple(g, gX, c1, c2) || proveDHTuple(g, gX, c2, c1)
    val (x, y) = (BigInt(424242), BigInt(171717))
    val g = Secp256k1Group.Generator
    val (gy, gxy) = ((g * y).bytes, (g * (x * y)).bytes)
    val script = ByteVector("full-mix program".getBytes("UTF-8"))
    val scriptHash = xyz.kd5ujc.core.hash.Hasher[xyz.kd5ujc.core.hash.Blake2b256].digest(script).bytes
    val message = ByteVector.fill(32)(3)
    val program =
      """{"and": [
        |  {"==": [{"length": {"var": "outputs"}}, 2]},
        |  {"==": [{"var": "outputs.0.value"}, {"var": "self.value"}]},
        |  {"==": [{"var": "outputs.1.value"}, {"var": "self.value"}]},
        |  {"==": [{"blake2b256": {"var": "outputs.0.script"}}, {"var": "fullMixScriptHash"}]},
        |  {"==": [{"blake2b256": {"var": "outputs.1.script"}}, {"var": "fullMixScriptHash"}]},
        |  {"==": [{"var": "outputs.1.r4"}, {"var": "outputs.0.r5"}]},
        |  {"==": [{"var": "outputs.1.r5"}, {"var": "outputs.0.r4"}]},
        |  {"sigma_verify": [
        |    {"type": "or", "children": [
        |      {"type": "dhtuple", "g": {"var": "g"}, "h": {"var": "self.gX"}, "u": {"var": "outputs.0.r4"}, "v": {"var": "outputs.0.r5"}},
        |      {"type": "dhtuple", "g": {"var": "g"}, "h": {"var": "self.gX"}, "u": {"var": "outputs.0.r5"}, "v": {"var": "outputs.0.r4"}}]},
        |    {"var": "proof"}, {"var": "msg"}]}]}""".stripMargin
    def out(r4: ByteVector, r5: ByteVector, value: Int = 10) =
      s"""{"value": $value, "script": ${h(script)}, "r4": ${h(r4)}, "r5": ${h(r5)}}"""
    def data(outputs: List[String], proof: ByteVector) =
      s"""{"g": ${h(g.bytes)}, "self": {"value": 10, "gX": ${h((g * x).bytes)}}, "fullMixScriptHash": ${h(scriptHash)},
         | "outputs": [${outputs.mkString(", ")}], "proof": ${h(proof)}, "msg": ${h(message)}}""".stripMargin
    // g is read from data here for brevity; a real contract fixes it as a literal, since a proposition built from the
    // spender's own arguments lets the spender choose a statement they can prove (docs/specs/sigma.md section 8).
    // Bob puts Alice's output (c2 = g^xy) second; his proof covers whichever order he chose
    val outputs = List(out(gy, gxy), out(gxy, gy))
    val prop = SigmaProp.or(
      Vector(
        tuple(g, g * x, Secp256k1Group.decode(gy).toOption.get, Secp256k1Group.decode(gxy).toOption.get),
        tuple(g, g * x, Secp256k1Group.decode(gxy).toOption.get, Secp256k1Group.decode(gy).toOption.get)
      )
    )
    val identity = ByteVector.fill(33)(0)
    prove(b.random, prop, Vector(y), message).map { proof =>
      expect
        .same(Right(True), run(b.jlvm, program, data(outputs, proof)).result)
        .and(expect.same(Right(False), run(b.jlvm, program, data(List(out(gy, gxy), out(gy, gxy)), proof)).result))
        .and(expect.same(Right(False), run(b.jlvm, program, data(List(out(gy, gxy), out(gxy, gy, value = 9)), proof)).result))
        .and(
          expect
            .same(sigmaRefusal(Op.SigmaVerify)(SigmaError.ProofLength(112, 111)), run(b.jlvm, program, data(outputs, proof.drop(1))).result)
        )
        .and(
          expect.same(
            sigmaRefusal(Op.SigmaVerify)(SigmaError.InvalidProposition(SigmaError.PropositionReason.Identity(SigmaError.PointRole.U))),
            run(b.jlvm, program, data(List(out(identity, identity), out(identity, identity)), proof)).result
          )
        )
    }
  }

  test("schnorr_verify rejects the identity key: anyone could prove dlog(O), as metakit warned") { b =>
    IO {
      // the forgery that would verify if O were accepted: any z, a = z·G, e = H(transcript(a) || msg)
      val z = BigInt(12345)
      val a = Secp256k1Group.base(z).bytes
      val o = ByteVector.fill(33)(0)
      val statement = ByteVector(0x10, 0x01, 0x08, 0xcd) ++ o ++ ByteVector(0x73, 0x00)
      val transcript = ByteVector(0x01, 0x00, statement.size.toInt) ++ statement ++ ByteVector(0x00, 0x21) ++ a
      val msg = ByteVector.fill(32)(5)
      val e = xyz.kd5ujc.crypto.sigma.Sigma.challenge(transcript, msg)
      val forged = e ++ Secp256k1Group.scalarBytes(z)
      val outcome = run(
        b.jlvm,
        """{"schnorr_verify": [{"var": "pk"}, {"var": "msg"}, {"var": "sig"}]}""",
        s"""{"pk": ${h(o)}, "msg": ${h(msg)}, "sig": ${h(forged)}}"""
      )
      expect.same(
        sigmaRefusal(Op.SchnorrVerify)(
          SigmaError.InvalidProposition(SigmaError.PropositionReason.Identity(SigmaError.PointRole.PublicKey))
        ),
        outcome.result
      )
    }
  }

  test("sigma_verify: malformed propositions are crypto errors") { b =>
    IO {
      // each proof has the length the proposition would fix if its flaw were ignored (sigma.md §5: 24 + 32 per leaf
      // + 24 (n - k) per threshold), so only the flaw named can make it an error; a well-formed one gives false
      val proof = (n: Int) => "\"0x" + "01" * n + "\""
      val p = (prop: String, n: Int) => run(b.jlvm, s"""{"sigma_verify": [$prop, ${proof(n)}, "0x00"]}""", "{}").result
      val leaf = s"""{"type": "dlog", "pk": "$G"}"""
      val offCurve = "0x02" + "00" * 31 + "05" // 5^3 + 7 is not a square modulo the field prime
      import SigmaError.{PointRole, PropositionKind, PropositionReason}
      def proposition(r: PropositionReason) = sigmaRefusal(Op.SigmaVerify)(SigmaError.InvalidProposition(r))
      def point(role:    PointRole, e: Secp256k1Group.DecodeError) = sigmaRefusal(Op.SigmaVerify)(SigmaError.InvalidPoint(role, e))
      // x of no point: refused for it, with BouncyCastle's own refusal retained as the cause
      def noPoint(role: PointRole, result: Either[JlvmError, CanonicalValue]) = result match {
        case Left(
              JlvmError.Crypto(
                Op.SigmaVerify,
                JlvmError.CryptoReason.Refused(
                  CryptoCause.Sigma(SigmaError.InvalidPoint(r, Secp256k1Group.DecodeError.NotOnCurve(cause))),
                  JlvmError.Role.Argument
                )
              )
            ) =>
          expect.same(role, r).and(expect.same(classOf[IllegalArgumentException], cause.getClass))
        case other => failure(s"expected $role off the curve with the decoder's refusal, got $other")
      }
      expect
        .same(Right(False), p(leaf, 56))
        .and(expect.same(proposition(PropositionReason.EmptyChildren), p("""{"type": "or", "children": []}""", 24)))
        .and(
          expect.same(point(PointRole.PublicKey, Secp256k1Group.DecodeError.Width(33, 1)), p("""{"type": "dlog", "pk": "0x02"}""", 56))
        )
        // a single-key map needs "object"
        .and(expect.same(proposition(PropositionReason.Fields(PropositionKind.Dlog, 1)), p("""{"object": {"type": "dlog"}}""", 56)))
        .and(
          expect.same(
            proposition(PropositionReason.Fields(PropositionKind.Dlog, 3)),
            p(s"""{"type": "dlog", "pk": "$G", "extra": 1}""", 56)
          )
        )
        .and(
          expect.same(
            proposition(PropositionReason.Fields(PropositionKind.Dlog, 3)),
            p(s"""{"type": "dlog", "pk": "$G", "children": [$leaf]}""", 56)
          )
        )
        .and(noPoint(PointRole.PublicKey, p(s"""{"type": "dlog", "pk": "$offCurve"}""", 56)))
        .and(noPoint(PointRole.G, p(s"""{"type": "dhtuple", "g": "$offCurve", "h": "$G", "u": "$G", "v": "$G"}""", 56)))
        .and(expect.same(proposition(PropositionReason.UnknownType), p(s"""{"type": "xor", "children": [$leaf]}""", 56)))
        .and(expect.same(proposition(PropositionReason.Threshold(0, 1)), p(s"""{"type": "threshold", "k": 0, "children": [$leaf]}""", 80)))
        .and(expect.same(proposition(PropositionReason.Threshold(2, 1)), p(s"""{"type": "threshold", "k": 2, "children": [$leaf]}""", 32)))
        .and(expect.same(sigmaRefusal(Op.SigmaVerify)(SigmaError.ProofLength(56, 1)), p(leaf, 1)))
    }
  }

  test("sigma_verify: the proof's and the message's kinds come before the proposition is decoded (#298)") { b =>
    IO {
      // cheap checks first (conformance.md section 5): each kind is O(1), the proposition's decoding is not
      val bad = """{"type": "xor", "children": []}"""
      val p = (proof: String, msg: String) => run(b.jlvm, s"""{"sigma_verify": [$bad, $proof, $msg]}""", "{}").result
      def notBytes(actual: ValueKind) = Left(JlvmError.Type(Op.SigmaVerify, JlvmError.TypeReason.Expected(Vector(ValueKind.Bytes), actual)))
      expect
        .same(notBytes(ValueKind.Int), p("1", "\"0x00\""))
        .and(expect.same(notBytes(ValueKind.Text), p("\"0x00\"", "\"m\"")))
        .and(expect.same(notBytes(ValueKind.Null), p("null", "true")))
        .and(
          expect.same(
            sigmaRefusal(Op.SigmaVerify)(SigmaError.InvalidProposition(SigmaError.PropositionReason.UnknownType)),
            p("\"0x00\"", "\"0x00\"")
          )
        )
    }
  }

  /** The generator, compressed: a well-formed key, so the malformed cases above fail for the reason they name. */
  private val G = "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

  // ---- Ethereum: keccak256, ecrecover and EIP-191 personal_sign

  test("ecrecover gives the signer of an EIP-191 personal_sign message built in the program") { b =>
    IO {
      val key = BigInt("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318", 16)
      val hash = EthKeys.keccak("transfer 10 to bob")
      val sig = EthKeys.sign(key, EthKeys.personal(hash))
      val program =
        s"""{"ecrecover": [{"keccak256": {"cat": ["${EthKeys.hex(EthKeys.PersonalPrefix)}", {"var": "hash"}]}}, {"var": "sig"}]}"""
      def recover(h: ByteVector, s: ByteVector) =
        run(b.jlvm, program, s"""{"hash": "${EthKeys.hex(h)}", "sig": "${EthKeys.hex(s)}"}""").result
      val n = BigInt("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
      val highS =
        sig.take(32) ++ ByteVector((n - BigInt(1, sig.slice(32, 64).toArray)).toByteArray).takeRight(32).padLeft(32) ++ sig.takeRight(1)
      expect
        .same(Right(CBytes(EthKeys.address(key))), recover(hash, sig))
        .and(
          expect(
            recover(EthKeys.keccak("transfer 99 to eve"), sig).exists(_ != CBytes(EthKeys.address(key))),
            "another message, another signer"
          )
        )
        // the high-s twin is an error, never a value
        .and(expect.same(Left(JlvmError.Crypto(Op.Ecrecover, JlvmError.CryptoReason.NoRecoveredKey)), recover(hash, highS)))
        .and(
          expect.same(
            signingRefusal(Op.Ecrecover)(
              CryptoError.InvalidEncoding(
                CryptoError.Subject.EcrecoverSignature,
                CryptoError.EncodingReason.Recovery(Ecrecover.Error.InvalidRecoveryId(29))
              )
            ),
            recover(hash, sig.dropRight(1) :+ 29.toByte)
          )
        )
        .and(
          expect.same(
            signingRefusal(Op.Ecrecover)(
              CryptoError.InvalidEncoding(
                CryptoError.Subject.EcrecoverSignature,
                CryptoError.EncodingReason.Recovery(Ecrecover.Error.SignatureLength(64))
              )
            ),
            recover(hash, sig.drop(1))
          )
        )
    }
  }

  test("a failed recovery cannot equal an unset owner: it is an error, never null or the zero address") { b =>
    IO {
      val garbage = ByteVector.fill(32)(0) ++ ByteVector.fill(32)(1) :+ 27.toByte
      val program = """{"==": [{"ecrecover": [{"var": "digest"}, {"var": "sig"}]}, {"var": "owner"}]}"""
      // no owner set
      expect.same(
        Left(JlvmError.Crypto(Op.Ecrecover, JlvmError.CryptoReason.NoRecoveredKey)),
        run(b.jlvm, program, s"""{"digest": "0x${"00" * 32}", "sig": "${EthKeys.hex(garbage)}"}""").result
      )
    }
  }

  test("keccak256 of text and bytes; cat concatenates bytes only when every argument is bytes") { b =>
    IO {
      def eval(p: String) = run(b.jlvm, p, "{}").result
      expect
        .same(Right(CBytes(EthKeys.keccak("abc"))), eval("""{"keccak256": "abc"}"""))
        .and(expect.same(Right(CBytes(EthKeys.keccak("abc"))), eval("""{"keccak256": "0x616263"}""")))
        .and(expect.same(Right(CBytes(ByteVector(1, 2, 3))), eval("""{"cat": ["0x01", "0x0203"]}""")))
        // bytes and text do not mix
        .and(
          expect.same(Left(JlvmError.Type(Op.Cat, JlvmError.TypeReason.TextRendering(ValueKind.Bytes))), eval("""{"cat": ["0x01", "a"]}"""))
        )
    }
  }

  // ---- programs over verified facts (metakit's worked examples)

  private def text(s: String): CanonicalValue = JlvmFixtureFailure.value(CanonicalValue.text(s))

  /** The arguments of the first metakit zk vector of `op` whose expected result is `true`. */
  private def validArgs(op: Op): IO[Vector[Json]] =
    MetakitZkCases.cases.flatMap { cases =>
      IO.fromOption(cases.find(c => c.op == op && c.expected.contains(Json.True)).map(_.args))(
        JlvmFixtureFailure(FixtureShape.NoValidVector(op))
      )
    }

  /** An argument the JLVM surface reads as bytes, as it reads it. */
  private def hexArgument(op: Op, index: Int)(j: Json): Either[FixtureShape, ByteVector] =
    j.asString.flatMap(JsonSurface.hexBytes).toRight(FixtureShape.HexArgument(op, index))

  private def nonEmpty[A](op: Op, index: Int)(a: Either[FixtureShape, A], empty: A => Boolean): Either[FixtureShape, A] =
    a.flatMap(v => Either.cond(!empty(v), v, FixtureShape.EmptyArgument(op, index)))

  private final case class Groth16Call(vkey: ByteVector, publicValues: ByteVector, proof: ByteVector)
  private final case class PmtCall(root: ByteVector, leaf: ByteVector, index: BigInt, siblings: Vector[ByteVector], depth: BigInt)

  /** A verifying `groth16_verify` call's three byte strings, or the fixture fails with the field it cannot read. */
  private val groth16Call: IO[Groth16Call] = validArgs(Op.Groth16Verify).flatMap { args =>
    val hex = hexArgument(Op.Groth16Verify, _)
    (args match {
      // the public values are mutated, so they must have a byte to flip
      case Vector(vkey, values, proof) =>
        (hex(0)(vkey), nonEmpty(Op.Groth16Verify, 1)(hex(1)(values), _.isEmpty), hex(2)(proof)).mapN(Groth16Call.apply)
      case other => Left(FixtureShape.Arguments(Op.Groth16Verify, 3, other.size))
    }).leftMap(JlvmFixtureFailure(_)).liftTo[IO]
  }

  /** A verifying `pmt_verify` call: root, leaf, index, siblings and depth, each read as its type. */
  private val pmtCall: IO[PmtCall] = validArgs(Op.PmtVerify).flatMap { args =>
    val hex = hexArgument(Op.PmtVerify, _)
    (args match {
      case Vector(root, leaf, index, siblings, depth) =>
        (
          hex(0)(root),
          hex(1)(leaf),
          index.asNumber.flatMap(_.toBigInt).toRight(FixtureShape.IntegerArgument(Op.PmtVerify, 2)),
          // the first sibling is replaced, so there must be one
          nonEmpty(Op.PmtVerify, 3)(
            siblings.asArray.toRight(FixtureShape.ArrayArgument(Op.PmtVerify, 3)).flatMap(_.traverse(hex(3))),
            _.isEmpty
          ),
          depth.asNumber.flatMap(_.toBigInt).toRight(FixtureShape.IntegerArgument(Op.PmtVerify, 4))
        ).mapN(PmtCall.apply)
      case other => Left(FixtureShape.Arguments(Op.PmtVerify, 5, other.size))
    }).leftMap(JlvmFixtureFailure(_)).liftTo[IO]
  }

  test("a policy over verified facts: granted only when the Groth16 proof and the Merkle path both verify") { b =>
    (groth16Call, pmtCall).mapN { (groth16, pmt) =>
      val program =
        """{"if": [{"and": [
          |  {"groth16_verify": [{"var": "vkey"}, {"var": "publicValues"}, {"var": "proof"}]},
          |  {"pmt_verify": [{"var": "root"}, {"var": "leaf"}, {"var": "index"}, {"var": "siblings"}, {"var": "depth"}]}]},
          |  "granted", "denied"]}""".stripMargin
      def hex(b: ByteVector) = Json.fromString("0x" + b.toHex)
      // the lowest bit of the last public-values byte flipped: the proof is well formed, but the pairing check fails
      val otherValues = groth16.publicValues.update(groth16.publicValues.size - 1, (groth16.publicValues.last ^ 1).toByte)
      val badSiblings = (ByteVector.low(31) :+ 7.toByte) +: pmt.siblings.drop(1)
      def data(values: ByteVector, siblings: Vector[ByteVector]) =
        Json
          .obj(
            "vkey"         -> hex(groth16.vkey),
            "publicValues" -> hex(values),
            "proof"        -> hex(groth16.proof),
            "root"         -> hex(pmt.root),
            "leaf"         -> hex(pmt.leaf),
            "index"        -> Json.fromBigInt(pmt.index),
            "siblings"     -> Json.fromValues(siblings.map(hex)),
            "depth"        -> Json.fromBigInt(pmt.depth)
          )
          .noSpaces
      expect
        .same(Left(Groth16Error.PairingCheckFailed), Sp1Groth16.verify(Bn254Engine.reference)(groth16.vkey, otherValues, groth16.proof))
        .and(expect.same(Right(()), Sp1Groth16.verify(Bn254Engine.reference)(groth16.vkey, groth16.publicValues, groth16.proof)))
        .and(expect.same(Right(text("granted")), run(b.jlvm, program, data(groth16.publicValues, pmt.siblings)).result))
        .and(expect.same(Right(text("denied")), run(b.jlvm, program, data(otherValues, pmt.siblings)).result))
        .and(expect.same(Right(text("denied")), run(b.jlvm, program, data(groth16.publicValues, badSiblings)).result))
    }
  }

  // Eth2 fast_aggregate_verify_valid_3d7576f3c0e3570a (ethereum/bls12-381-tests v0.1.2): three signers, one message
  private val quorum = List(
    "0xa491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20fd6e10c1b77654d067c0618f6e5a7f79a",
    "0xb301803f8b5ac4a1133581fc676dfedc60d891dd5fa99028805e5ea5b08d3491af75d0707adab3b70c6a6a580217bf81",
    "0xb53d21a4cfd562c469cc81514d4ce5a6b577d8403d32a394dc265dd190b47fa9f829fdd7963afdf972e5e77854051f6f"
  )
  private val quorumMessage = "0x" + "ab" * 32
  private val quorumSignature =
    "0x9712c3edd73a209c742b8250759db12549b3eaf43b5ca61376d9f30e2747dbcf842d8b2ac0901d2a093713e20284a767" +
    "0fcf6954e9ab93de991bb9b313e664785a075fc285806fa5224c82bde146561b446ccfc706a64b8579513cfc4ff1d930"

  test("bls_aggregate_verify gates a program on a published quorum; a key left out of the set is false") { b =>
    IO {
      val bare = """{"bls_aggregate_verify": [{"var": "keys"}, {"var": "msg"}, {"var": "sig"}]}"""
      val gate = s"""{"if": [$bare, "authorized", "rejected"]}"""
      def data(keys: List[String]) =
        s"""{"keys": [${keys.map(k => s"\"$k\"").mkString(", ")}], "msg": "$quorumMessage", "sig": "$quorumSignature"}"""
      expect
        .same(Right(True), run(b.jlvm, bare, data(quorum)).result)
        .and(expect.same(Right(False), run(b.jlvm, bare, data(quorum.take(2))).result))
        .and(expect.same(Right(text("authorized")), run(b.jlvm, gate, data(quorum)).result))
        .and(expect.same(Right(text("rejected")), run(b.jlvm, gate, data(quorum.take(2))).result))
    }
  }

  test("bn254_pairing: each extra pair costs the same, its weight at the pairing's rate plus its literal nodes") { b =>
    IO {
      val g1 = "0x" + "00" * 31 + "01" + "00" * 31 + "02"
      val g2 = "0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2" +
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed" +
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b" +
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
      val pair = s"""["$g1", "$g2"]"""
      def gas(n: Int) = run(b.jlvm, s"""{"bn254_pairing": [${List.fill(n)(pair).mkString(", ")}]}""", "{}").gasUsed.value
      val schedule = OpsOnly.schedule
      val pairValue = JlvmFixtureFailure.value(JsonSurface.parse(pair))
      // one more array expression of two byte literals, and the pair's weight at the pairing's per-unit rate
      val perPair = 3 * schedule.literal.value + 2 * schedule.element.value + schedule.sized(Op.Bn254Pairing, Vector(pairValue)).value
      expect
        .same(195L, pairValue.weight)
        .and(expect.same(perPair, gas(2) - gas(1)))
        .and(expect.same(perPair, gas(3) - gas(2)))
    }
  }

  test("schnorr_verify: a tampered response or another message is false; a one-leaf sigma_verify agrees on each") { b =>
    IO {
      val program = """{"schnorr_verify": [{"var": "pk"}, {"var": "msg"}, {"var": "sig"}]}"""
      val oneLeaf = """{"sigma_verify": [{"type": "dlog", "pk": {"var": "pk"}}, {"var": "sig"}, {"var": "msg"}]}"""
      val msg = "0x1dc01772ee0171f5f614c673e3c7fa1107a8cf727bdf5a6dadb379e93c0d1d00"
      val sig = "0xbcb866ba434d5c77869ddcbc3f09ddd62dd2d2539bf99076674d1ae0c32338ea95581fdc18a3b66789904938ac641eba1a66d234070207a2"
      val pk = "0x03cb0d49e4eae7e57059a3da8ac52626d26fc11330af8fb093fa597d8b93deb7b1"
      def data(m: String, s: String) = s"""{"pk": "$pk", "msg": "$m", "sig": "$s"}"""
      val cases = List(
        "valid"           -> data(msg, sig),
        "response byte"   -> data(msg, sig.dropRight(2) + "a3"),
        "challenge byte"  -> data(msg, "0xbdb8" + sig.drop(6)),
        "another message" -> data("0x1ec01772" + msg.drop(10), sig)
      )
      expect
        .same(Right(True), run(b.jlvm, program, data(msg, sig)).result)
        .and(expect.same(Right(False), run(b.jlvm, program, data(msg, sig.dropRight(2) + "a3")).result))
        .and(expect.same(Right(False), run(b.jlvm, program, data(msg, "0xbdb8" + sig.drop(6))).result))
        .and(expect.same(Right(False), run(b.jlvm, program, data("0x1ec01772" + msg.drop(10), sig)).result))
        .and(cases.foldMap { c =>
          val schnorr = run(b.jlvm, program, c._2).result
          val sigma = run(b.jlvm, oneLeaf, c._2).result
          expect(schnorr == sigma, s"${c._1}: schnorr_verify $schnorr, sigma_verify $sigma")
        })
    }
  }

  // ---- totality: hostile input to the signature, recovery and sigma operations gives a value or a typed error

  private given Show[Op] = Show.show(_.wire)
  private given Show[CanonicalValue] = Show.fromToString

  private val signatureOps: List[Op] =
    List(
      Op.Ed25519Verify,
      Op.Ed25519VerifyStrict,
      Op.Secp256k1Verify,
      Op.Bip340Verify,
      Op.BlsVerify,
      Op.BlsAggregateVerify,
      Op.SchnorrVerify,
      Op.SigmaVerify
    )

  private enum VerificationOutcome {
    case Unimplemented, BooleanValue, Address
    case Value(value: CanonicalValue)
    case Error(kind: JlvmErrorKind)
  }

  private def outcome(r: Option[Either[JlvmError, CanonicalValue]]): VerificationOutcome = r match {
    case scala.None                             => VerificationOutcome.Unimplemented
    case Some(Right(True)) | Some(Right(False)) => VerificationOutcome.BooleanValue
    case Some(Right(CBytes(a))) if a.size == 20 => VerificationOutcome.Address
    case Some(Right(other))                     => VerificationOutcome.Value(other)
    case Some(Left(e))                          => VerificationOutcome.Error(e.kind)
  }

  private val errors: Set[VerificationOutcome] =
    Set(JlvmErrorKind.Type, JlvmErrorKind.Arity, JlvmErrorKind.Crypto).map(VerificationOutcome.Error(_))

  /** Well-formed keys and signatures, so that generated arguments also get past decoding. */
  private val knownBytes: List[ByteVector] = List(
    hex"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    hex"03cb0d49e4eae7e57059a3da8ac52626d26fc11330af8fb093fa597d8b93deb7b1",
    ByteVector.low(33),
    hex"5866666666666666666666666666666666666666666666666666666666666666",
    ByteVector.fromValidHex(quorum.head.drop(2)),
    ByteVector.fromValidHex(quorumSignature.drop(2))
  )

  /** Exact widths of the schemes' keys, signatures, digests and proofs, with plausible first bytes. */
  private val biasedBytes: Gen[CanonicalValue] =
    for {
      n    <- Gen.oneOf(0, 1, 24, 31, 32, 33, 47, 48, 49, 55, 56, 57, 63, 64, 65, 66, 95, 96, 97, 128)
      head <- Gen.oneOf(0x00, 0x02, 0x03, 0x04, 0x1b, 0x1c, 0x80, 0xa0, 0xc0, 0xe0, 0xff).map(_.toByte)
      tail <- Gen.listOfN(math.max(n - 1, 0), Gen.choose(Byte.MinValue, Byte.MaxValue))
    } yield CBytes(if (n == 0) ByteVector.empty else ByteVector(head +: tail))

  private def array(xs: Seq[CanonicalValue]): CanonicalValue =
    JlvmFixtureFailure.value(CanonicalValue.array(xs.toVector))

  private val cryptoArg: Gen[CanonicalValue] = Gen.frequency(
    6 -> biasedBytes,
    2 -> Gen.oneOf(knownBytes).map(CBytes(_)),
    1 -> Gen.oneOf[CanonicalValue](CNull, True, CInt(7), text("0xabc")),
    1 -> Gen.choose(0, 4).flatMap(Gen.listOfN(_, biasedBytes)).map(array)
  )

  test("every signature, recovery and sigma op is total: random and exact-width arguments give a value or a typed error") { b =>
    val ops = Gen.oneOf(Op.Ecrecover :: signatureOps)
    forall(Gen.zip(ops, Gen.choose(0, 4).flatMap(Gen.listOfN(_, cryptoArg)).map(_.toVector))) {
      case (op, args) =>
        val o = outcome(b.ops(op, args))
        val allowed = if (op == Op.Ecrecover) errors + VerificationOutcome.Address else errors + VerificationOutcome.BooleanValue
        expect(allowed(o), s"${op.wire}: unexpected outcome $o")
    }
  }

  test("structured hostile input to the signature and sigma ops gives the typed error the specs define") { b =>
    IO {
      def arr(vs:   CanonicalValue*): CanonicalValue = array(vs)
      def node(kvs: (String, CanonicalValue)*): CanonicalValue = JlvmFixtureFailure.value(CanonicalValue.map(kvs.toList))
      def int(n:    Int): CanonicalValue = CInt(n)
      val g = CBytes(hex"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
      val identity33 = CBytes(ByteVector.low(33))
      val msg = CBytes(hex"00")
      val blsKey = CBytes(ByteVector.fromValidHex(quorum.head.drop(2)))
      val aggregate = CBytes(ByteVector.fromValidHex(quorumSignature.drop(2)))
      val proof56 = CBytes(ByteVector.fill(24)(1) ++ ByteVector.low(32))
      val zIsQ = CBytes(ByteVector.fill(24)(1) ++ Secp256k1Group.scalarBytes(Secp256k1Group.Order))
      def dlog(pk: CanonicalValue) = node("type" -> text("dlog"), "pk" -> pk)
      val deep = (0 until 80).foldLeft(dlog(g))((acc, _) => node("type" -> text("and"), "children" -> arr(acc)))
      val dhtuple = node("type" -> text("dhtuple"), "g" -> g, "h" -> g, "u" -> identity33, "v" -> identity33)
      val threshold = node("type" -> text("threshold"), "k" -> int(5), "children" -> arr(dlog(g), dlog(g)))
      val wide = node("type" -> text("or"), "children" -> arr(Vector.fill(256)(dlog(g))*))
      import JlvmError.{ArgumentCount, CryptoReason, Role, TypeReason}
      import SigmaError.{PointRole, PropositionKind, PropositionReason}
      // the whole refusal of each fixed input: its operation, reason and the typed cause it carries
      def refuses(op: Op, args: CanonicalValue*)(error: JlvmError) =
        expect.same(Some(Left(error)), b.ops(op, args.toVector))
      def arity(op: Op, actual: Int) = JlvmError.Arity(op, ArgumentCount.Exactly(3), actual)
      def kind(op: Op, expected: ValueKind, actual: ValueKind, role: Role = Role.Argument) =
        JlvmError.Type(op, TypeReason.Expected(Vector(expected), actual, role))
      def signing(op: Op)(e: CryptoError) = JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Signing(e)))
      def sigmaOf(op: Op)(e: SigmaError) = JlvmError.Crypto(op, CryptoReason.Refused(CryptoCause.Sigma(e)))
      val shortBlsKey =
        CryptoError.InvalidEncoding(CryptoError.Subject.VerifyingKey(CryptoError.Scheme.Bls), CryptoError.EncodingReason.Length(48, 1))
      // blst's own failure is a foreign cause: its operation, class and diagnostic are compared, not its identity
      def blst(op: Op, args: CanonicalValue*)(operation: CryptoError.Operation)(expected: CryptoError.BackendFailure => CryptoError) =
        b.ops(op, args.toVector) match {
          case Some(Left(JlvmError.Crypto(`op`, CryptoReason.Refused(CryptoCause.Signing(e), Role.Argument)))) =>
            val backend = e match {
              case CryptoError.InvalidKey(CryptoError.KeyReason.Decode(_, CryptoError.DecodeFailure.Backend(f))) => Some(f)
              case CryptoError.InvalidEncoding(_, CryptoError.EncodingReason.BlsDecode(f))                       => Some(f)
              case _                                                                                             => None
            }
            backend.fold(failure(s"${op.wire}: expected a blst failure, got $e")) { f =>
              expect
                .same(expected(f), e)
                .and(expect.same(operation, f.operation))
                .and(expect.same(classOf[RuntimeException], f.cause.getClass))
                .and(expect.same("BLST_ERROR: bad point encoding", f.cause.getMessage))
            }
          case other => failure(s"${op.wire}: expected a blst refusal, got $other")
        }
      val bls =
        refuses(Op.BlsVerify)(JlvmError.Arity(Op.BlsVerify, ArgumentCount.Exactly(3), 0))
          .and(refuses(Op.BlsVerify, msg, msg)(arity(Op.BlsVerify, 2)))
          .and(refuses(Op.BlsVerify, int(1), int(2), int(3))(kind(Op.BlsVerify, ValueKind.Bytes, ValueKind.Int)))
          .and(refuses(Op.BlsVerify, text("0xabc"), msg, aggregate)(kind(Op.BlsVerify, ValueKind.Bytes, ValueKind.Text)))
          .and(refuses(Op.BlsVerify, msg, msg, msg)(signing(Op.BlsVerify)(shortBlsKey)))
          .and(
            blst(Op.BlsVerify, CBytes(ByteVector.fill(48)(0x11)), msg, CBytes(ByteVector.fill(96)(0x33)))(
              CryptoError.Operation.BlsG1Decode
            )(f => CryptoError.InvalidKey(CryptoError.KeyReason.Decode(CryptoError.Scheme.Bls, CryptoError.DecodeFailure.Backend(f))))
          )
          .and(refuses(Op.BlsAggregateVerify)(arity(Op.BlsAggregateVerify, 0)))
          .and(expect.same(Some(Right(False)), b.ops(Op.BlsAggregateVerify, Vector(arr(), msg, aggregate))))
          .and(
            refuses(Op.BlsAggregateVerify, msg, msg, aggregate)(kind(Op.BlsAggregateVerify, ValueKind.Array, ValueKind.Bytes, Role.Keys))
          )
          .and(refuses(Op.BlsAggregateVerify, arr(Vector.fill(5000)(msg)*), msg, aggregate)(signing(Op.BlsAggregateVerify)(shortBlsKey)))
          .and(refuses(Op.BlsAggregateVerify, arr(int(1)), int(2), int(3))(kind(Op.BlsAggregateVerify, ValueKind.Bytes, ValueKind.Int)))
          .and(
            blst(Op.BlsAggregateVerify, arr(blsKey), msg, CBytes(ByteVector.fill(96)(0x33)))(CryptoError.Operation.BlsG2Decode)(f =>
              CryptoError.InvalidEncoding(CryptoError.Subject.Signature(CryptoError.Scheme.Bls), CryptoError.EncodingReason.BlsDecode(f))
            )
          )
      val schnorr =
        refuses(Op.SchnorrVerify)(arity(Op.SchnorrVerify, 0))
          .and(refuses(Op.SchnorrVerify, g, msg)(arity(Op.SchnorrVerify, 2)))
          .and(refuses(Op.SchnorrVerify, int(1), int(2), int(3))(kind(Op.SchnorrVerify, ValueKind.Bytes, ValueKind.Int)))
          .and(
            refuses(Op.SchnorrVerify, CBytes(hex"04" ++ ByteVector.fill(32)(1)), msg, proof56)(
              sigmaOf(Op.SchnorrVerify)(SigmaError.InvalidPoint(PointRole.PublicKey, Secp256k1Group.DecodeError.InvalidPrefix(4)))
            )
          )
          .and(
            // x is not below the field modulus: refused before it is decompressed
            refuses(Op.SchnorrVerify, CBytes(hex"02" ++ ByteVector.high(32)), msg, proof56)(
              sigmaOf(Op.SchnorrVerify)(SigmaError.InvalidPoint(PointRole.PublicKey, Secp256k1Group.DecodeError.CoordinateRange))
            )
          )
          .and(
            refuses(Op.SchnorrVerify, identity33, msg, proof56)(
              sigmaOf(Op.SchnorrVerify)(SigmaError.InvalidProposition(PropositionReason.Identity(PointRole.PublicKey)))
            )
          )
          .and(refuses(Op.SchnorrVerify, g, msg, CBytes(hex"dead"))(sigmaOf(Op.SchnorrVerify)(SigmaError.ProofLength(56, 2))))
          .and(refuses(Op.SchnorrVerify, g, msg, zIsQ)(sigmaOf(Op.SchnorrVerify)(SigmaError.ResponseOutOfRange)))
          .and(refuses(Op.SchnorrVerify, g, text("0xabc"), proof56)(kind(Op.SchnorrVerify, ValueKind.Bytes, ValueKind.Text)))
          .and(expect.same(Some(Right(False)), b.ops(Op.SchnorrVerify, Vector(g, msg, proof56))))
      def proposition(r: PropositionReason) = sigmaOf(Op.SigmaVerify)(SigmaError.InvalidProposition(r))
      val sigma =
        refuses(Op.SigmaVerify)(arity(Op.SigmaVerify, 0))
          .and(refuses(Op.SigmaVerify, dlog(g), proof56)(arity(Op.SigmaVerify, 2)))
          .and(refuses(Op.SigmaVerify, msg, proof56, msg)(proposition(PropositionReason.ExpectedObject)))
          .and(refuses(Op.SigmaVerify, node("type" -> text("xor"), "pk" -> g), proof56, msg)(proposition(PropositionReason.UnknownType)))
          .and(
            refuses(Op.SigmaVerify, node("type" -> text("dlog")), proof56, msg)(
              proposition(PropositionReason.Fields(PropositionKind.Dlog, 1))
            )
          )
          .and(refuses(Op.SigmaVerify, dlog(identity33), proof56, msg)(proposition(PropositionReason.Identity(PointRole.PublicKey))))
          .and(refuses(Op.SigmaVerify, dhtuple, proof56, msg)(proposition(PropositionReason.Identity(PointRole.U))))
          .and(refuses(Op.SigmaVerify, threshold, proof56, msg)(proposition(PropositionReason.Threshold(5, 2))))
          .and(refuses(Op.SigmaVerify, dlog(g), zIsQ, msg)(sigmaOf(Op.SigmaVerify)(SigmaError.ResponseOutOfRange)))
          .and(
            refuses(Op.SigmaVerify, dlog(g), CBytes(ByteVector.low(200000)), msg)(
              sigmaOf(Op.SigmaVerify)(SigmaError.ProofLength(56, 200000))
            )
          )
          .and(refuses(Op.SigmaVerify, deep, proof56, msg)(proposition(PropositionReason.Depth(64))))
          .and(refuses(Op.SigmaVerify, wide, proof56, msg)(proposition(PropositionReason.Children(255))))
          .and(refuses(Op.SigmaVerify, dlog(g), proof56, int(1))(kind(Op.SigmaVerify, ValueKind.Bytes, ValueKind.Int)))
          // not 0x-hex, so text, not bytes
          .and(refuses(Op.SigmaVerify, dlog(g), proof56, text("0xZZ"))(kind(Op.SigmaVerify, ValueKind.Bytes, ValueKind.Text)))
          .and(expect.same(Some(Right(False)), b.ops(Op.SigmaVerify, Vector(dlog(g), proof56, msg))))
      bls.and(schnorr).and(sigma)
    }
  }

  /** Random, mostly malformed proposition trees: unknown types, missing and extra fields, any k, identity points. */
  private def sigmaNode(depth: Int): Gen[CanonicalValue] = {
    def m(kvs: List[(String, CanonicalValue)]) = JlvmFixtureFailure.value(CanonicalValue.map(kvs))
    val point = Gen.frequency(4 -> Gen.oneOf(knownBytes).map(CBytes(_): CanonicalValue), 3 -> biasedBytes)
    val tpe = Gen.oneOf("dlog", "dhtuple", "and", "or", "threshold", "xor", "", "DLOG").map(text)
    val leaf = for {
      t      <- tpe
      fields <- Gen.someOf("pk", "g", "h", "u", "v", "extra")
      pts    <- Gen.listOfN(fields.size, point)
    } yield m(("type" -> t) :: fields.toList.zip(pts))
    if (depth <= 0) leaf
    else
      Gen.frequency(
        3 -> leaf,
        2 -> (for {
          t  <- tpe
          k  <- Gen.choose(-2, 8)
          n  <- Gen.choose(0, 5)
          cs <- Gen.listOfN(n, sigmaNode(depth - 1))
        } yield m(List("type" -> t, "k" -> CInt(k), "children" -> array(cs))))
      )
  }

  /** Proofs at and around the length of small trees, including a response z = q. */
  private val sigmaProof: Gen[CanonicalValue] = Gen.frequency(
    3 -> (for {
      leaves <- Gen.choose(0, 8)
      delta  <- Gen.choose(-1, 1)
      bs     <- Gen.listOfN(math.max(24 + leaves * 56 + delta, 0), Gen.choose(Byte.MinValue, Byte.MaxValue))
    } yield CBytes(ByteVector(bs))),
    1 -> Gen.const(CBytes(ByteVector.fill(24)(1) ++ Secp256k1Group.scalarBytes(Secp256k1Group.Order))),
    1 -> biasedBytes
  )

  test("sigma_verify is total over random proposition trees and proofs") { b =>
    forall(Gen.zip(sigmaNode(4), sigmaProof, Gen.oneOf(biasedBytes, Gen.const(CInt(1): CanonicalValue)))) {
      case (prop, proof, msg) =>
        val o = outcome(b.ops(Op.SigmaVerify, Vector(prop, proof, msg)))
        expect(errors(o) || o == VerificationOutcome.BooleanValue, s"unexpected outcome $o")
    }
  }

  // ---- sigma gates and gas (metakit's worked examples; jlvm.md §6-§7)

  test("gates: a 2-of-3 issuer threshold and a DH-tuple statement decide 'authorized' or 'rejected'") { b =>
    val issuers = Vector(BigInt(11), BigInt(12), BigInt(13))
    val message = ByteVector("mint 100 to carol, nonce 7".getBytes(UTF_8))
    val thresholdGate =
      """{"if": [{"sigma_verify": [
        |  {"type": "threshold", "k": 2, "children": {"map": [{"var": "issuers"}, {"type": "dlog", "pk": {"var": "$current"}}]}},
        |  {"var": "proof"}, {"var": "msg"}]}, "authorized", "rejected"]}""".stripMargin
    def issuerData(proof: ByteVector) =
      s"""{"issuers": [${issuers.map(w => h(pk(w))).mkString(", ")}], "proof": ${h(proof)}, "msg": ${h(message)}}"""
    val g = Secp256k1Group.Generator
    val base = g * BigInt(99)
    val w = BigInt(4242)
    val dhGate =
      """{"if": [{"sigma_verify": [{"type": "dhtuple", "g": {"var": "g"}, "h": {"var": "h"}, "u": {"var": "u"}, "v": {"var": "v"}},
        |  {"var": "proof"}, {"var": "msg"}]}, "authorized", "rejected"]}""".stripMargin
    def dhData(v: ByteVector, proof: ByteVector) =
      s"""{"g": ${h(g.bytes)}, "h": ${h(base.bytes)}, "u": ${h((g * w).bytes)}, "v": ${h(v)}, "proof": ${h(proof)}, "msg": ${h(message)}}"""
    (
      prove(b.random, SigmaProp.threshold(2, issuers.map(i => key(Secp256k1Group.base(i)))), Vector(issuers(0), issuers(2)), message),
      prove(b.random, Right(tuple(g, base, g * w, base * w)), Vector(w), message)
    ).mapN { (tp, dp) =>
      expect
        .same(Right(text("authorized")), run(b.jlvm, thresholdGate, issuerData(tp)).result)
        .and(expect.same(Right(text("rejected")), run(b.jlvm, thresholdGate, issuerData(tp.update(30, (tp(30) ^ 1).toByte))).result))
        .and(expect.same(Right(text("authorized")), run(b.jlvm, dhGate, dhData((base * w).bytes, dp)).result))
        .and(expect.same(Right(text("rejected")), run(b.jlvm, dhGate, dhData((base * (w + 1)).bytes, dp)).result))
    }
  }

  test("sigma_verify gas: a DH-tuple leaf costs about twice a dlog leaf; a limit short of the charge runs out first") { b =>
    val w = BigInt(4242)
    val g = Secp256k1Group.Generator
    val base = g * BigInt(99)
    val message = ByteVector.fill(32)(1)
    def dlogProgram(proof: ByteVector) = s"""{"sigma_verify": [{"type": "dlog", "pk": ${h(pk(w))}}, ${h(proof)}, ${h(message)}]}"""
    def dhProgram(proof: ByteVector) =
      s"""{"sigma_verify": [{"type": "dhtuple", "g": ${h(g.bytes)}, "h": ${h(base.bytes)}, "u": ${h((g * w).bytes)}, "v": ${h(
          (base * w).bytes
        )}}, ${h(proof)}, ${h(message)}]}"""
    def at(program: String, limit: Long) =
      b.jlvm
        .evaluate(JlvmFixtureFailure.value(Parser.parse(program)), CNull, Map.empty, OpsOnly.copy(limit = GasLimit(Gas(limit))))
    (
      prove(b.random, SigmaProp.dlog(Secp256k1Group.base(w)), Vector(w), message),
      prove(b.random, Right(tuple(g, base, g * w, base * w)), Vector(w), message)
    ).mapN { (dl, dh) =>
      val dlog = at(dlogProgram(dl), GasLimit.Default.amount.value)
      val dhtuple = at(dhProgram(dh), GasLimit.Default.amount.value)
      val used = dhtuple.gasUsed.value
      val ratio = used.toDouble / dlog.gasUsed.value.toDouble
      // the operation's size charge is the last before its work (jlvm.md §7), so one gas short stops before the curve
      val starved = at(dhProgram(dh), used - 1)
      expect
        .same(Right(True), dlog.result)
        .and(expect.same(Right(True), dhtuple.result))
        .and(expect(ratio > 1.6 && ratio < 2.4, s"dhtuple / dlog = $ratio (${dhtuple.gasUsed} / ${dlog.gasUsed})"))
        .and(expect.same(Left(JlvmError.OutOfGas(used, used - 1)), starved.result))
        .and(expect.same(Gas(used - 1), starved.gasUsed))
    }
  }
}
