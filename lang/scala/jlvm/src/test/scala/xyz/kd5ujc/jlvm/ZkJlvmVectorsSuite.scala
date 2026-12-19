package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.effect.{IO, Resource}
import cats.syntax.all._

import scala.collection.immutable.TreeMap

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical._
import xyz.kd5ujc.core.hash.DomainTag
import xyz.kd5ujc.crypto.sigma.{Secp256k1Group, SigmaError}
import xyz.kd5ujc.jlvm.JlvmError.{ArithmeticReason, CryptoReason, LimitReason, MalformedReason, TypeReason}
import xyz.kd5ujc.jlvm.ProvedCall.{Field, Mismatch, NoStatement, Refusal, Undecodable}
import xyz.kd5ujc.models.hash_errors.HashErrorKind
import xyz.kd5ujc.models.jlvm_errors.{JlvmErrorKind, JlvmSite}
import xyz.kd5ujc.models.{zk_jlvm => zk, zk_jlvm_vectors => vectors}

import io.circe.syntax._
import io.circe.{Decoder, Json}
import scodec.bits.ByteVector
import weaver.{Expectations, IOSuite}

/**
 * shared/vectors/zk_jlvm_v5.json (docs/specs/zk-jlvm.md) against the reference: each call's statement, computed from
 * its texts by [[ProvedCall.statement]], is the file's, and its public values are that statement's canonical CBOR
 * (through the generated codec); [[ProvedCall.checkStatement]] accepts each call's public values and refuses each field
 * changed, naming it, in its order. Each pinned SP1 Groth16 proof verifies through the JLVM's own `groth16_verify` under
 * the guest's key, so a JLVM program verifies a proved JLVM call, and claims nothing else.
 */
object ZkJlvmVectorsSuite extends IOSuite {

  /** A call as the file writes it: its byte fields are hex text until they are read. */
  final case class RawCall(
    name:         String,
    program:      String,
    data:         String,
    env:          Option[Map[String, String]],
    gasLimit:     Long,
    statement:    Json,
    publicValues: String,
    proofBytes:   Option[String]
  )
  final case class RawFile(programVKey: String, calls: List[RawCall])

  given Decoder[RawCall] =
    Decoder.forProduct8("name", "program", "data", "env", "gasLimit", "statement", "publicValues", "proofBytes")(RawCall.apply)
  given Decoder[RawFile] = Decoder.forProduct2("programVKey", "calls")(RawFile.apply)

  final case class Call(
    name:         String,
    program:      String,
    data:         String,
    env:          Option[Map[String, String]],
    gasLimit:     Long,
    statement:    Json,
    publicValues: ByteVector,
    proofBytes:   Option[ByteVector]
  )
  final case class File(programVKey: ByteVector, calls: List[Call])

  /**
   * The file's byte fields read once, before any is indexed: the program key and each proof by their generated
   * sized-pattern codecs (SP1's 32 and 356 bytes, their lengths before their digits, as every SDK's decoder reads them),
   * and each call's public values as non-empty hex (the tests flip their last byte); or a [[FixtureShape]] names the
   * call, by index, and the field.
   */
  def resolve(raw: RawFile): Either[FixtureShape, File] = {
    def hex(call: Option[Int], field: ZkJlvmField)(t: String) =
      FixtureHex.digits(t).toRight(FixtureShape.ZkJlvmHex(call, field))
    def sized(call: Option[Int], field: ZkJlvmField, codec: Codec[String])(t: String) = {
      val read: Either[CanonicalError | DecodeFailure, String] = CanonicalValue.text(t).flatMap(codec.decoder.decode)
      read.leftMap(FixtureShape.ZkJlvmSchema(call, field, _)).flatMap(hex(call, field))
    }
    for {
      key <- sized(None, ZkJlvmField.ProgramVKey, vectors.ZkJlvmProgramVkey.codec)(raw.programVKey)
      calls <- raw.calls.zipWithIndex.traverse {
        case (c, i) =>
          for {
            values <- hex(Some(i), ZkJlvmField.PublicValues)(c.publicValues)
            _      <- Either.cond(values.nonEmpty, (), FixtureShape.ZkJlvmEmpty(i, ZkJlvmField.PublicValues))
            proof  <- c.proofBytes.traverse(sized(Some(i), ZkJlvmField.ProofBytes, vectors.ZkJlvmSp1Proof.codec))
          } yield Call(c.name, c.program, c.data, c.env, c.gasLimit, c.statement, values, proof)
      }
    } yield File(key, calls)
  }

  type Res = (Jlvm, File)

  private val path = Paths.get("shared", "vectors", "zk_jlvm_v5.json")

  def sharedResource: Resource[IO, Res] =
    Resource.eval(
      (
        Jlvm.load[IO],
        IO.blocking(new String(Files.readAllBytes(path), UTF_8))
          .flatMap(t => io.circe.parser.decode[RawFile](t).liftTo[IO])
          .flatMap(raw => resolve(raw).leftMap(JlvmFixtureFailure(_)).liftTo[IO])
      ).tupled
    )

  private def right[E <: JlvmFixtureFailure.Refusal, A](e: Either[E, A]): A = JlvmFixtureFailure.value(e)

  /** The call a row writes, read from its texts. */
  private def call(c: Call): ProvedCall =
    ProvedCall(
      right(Parser.parse(c.program)),
      right(JsonSurface.parse(c.data)),
      c.env.getOrElse(Map.empty).map { case (k, v) => k -> right(JsonSurface.parse(v)) },
      BigInt(c.gasLimit)
    )

  /** A statement as the file writes it: its digests in hex, and an error by its committed record. */
  private def json(s: zk.ZkJlvmStatement): Json =
    Json.obj(
      "language" -> s.language.asJson,
      "schedule" -> s.schedule.asJson,
      "program"  -> s.program.toHex.asJson,
      "input"    -> s.input.toHex.asJson,
      "bindings" -> s.bindings.toHex.asJson,
      "gasLimit" -> s.gasLimit.asJson,
      "gasUsed"  -> s.gasUsed.asJson,
      "outcome" -> (s.outcome match {
        case zk.ZkJlvmResult(r) => Json.obj("result" -> r.toHex.asJson)
        case e: zk.ZkJlvmError  => JlvmVectors.committedJson(e)
      })
    )

  /** The file's calls, by name, and the one of them with a pinned SP1 Groth16 proof. */
  private val callNames = Vector(
    "contract multisig_wallet: 2 of 3 owners sign",
    "contract multisig_wallet: an unrecoverable signature is an error",
    "contract erc721: mint with too little gas",
    "contract threshold_treasury: 2 of 3 sign",
    "contract vesting: release at 1333",
    "metakit HexOpsSuite: hex_to_int rejects a non-string argument (integer 5)",
    "metakit JsonLogicSpec: division by zero should throw error for integer division",
    "dilf4s sigma_verify: a 64-byte key (metakit's encoding) is InvalidPoint, its proof and message bytes",
    "dilf4s gas limit: 2^53 is Limit, with no gas used",
    "dilf4s input charges: a program that does not compile uses its input charges"
  )
  private val provedNames = Vector("contract multisig_wallet: 2 of 3 owners sign")

  /** The refused calls, by name, and each one's whole refusal; every other call has a result. */
  private val refusals: Map[String, JlvmError] = Map(
    "contract multisig_wallet: an unrecoverable signature is an error" -> JlvmError.Crypto(Op.Ecrecover, CryptoReason.NoRecoveredKey),
    "contract erc721: mint with too little gas"                        -> JlvmError.OutOfGas(455607L, 455573L),
    "metakit HexOpsSuite: hex_to_int rejects a non-string argument (integer 5)" ->
    JlvmError.Type(Op.HexToInt, TypeReason.Expected(Vector(ValueKind.Bytes, ValueKind.Text), ValueKind.Int)),
    "metakit JsonLogicSpec: division by zero should throw error for integer division" ->
    JlvmError.Arithmetic(Op.Div, ArithmeticReason.DivisionByZero),
    "dilf4s sigma_verify: a 64-byte key (metakit's encoding) is InvalidPoint, its proof and message bytes" -> JlvmError.Crypto(
      Op.SigmaVerify,
      CryptoReason.Refused(
        CryptoCause.Sigma(SigmaError.InvalidPoint(SigmaError.PointRole.PublicKey, Secp256k1Group.DecodeError.Width(33, 64L)))
      )
    ),
    "dilf4s gas limit: 2^53 is Limit, with no gas used" ->
    JlvmError.Limit(LimitReason.GasRange(GasLimit.Max.requested + 1, GasLimit.Max.requested)),
    "dilf4s input charges: a program that does not compile uses its input charges" ->
    JlvmError.Malformed(MalformedReason.DuplicateBinding)
  )

  test("each statement is its call's, each refusal is exact, and the public values are its canonical CBOR") {
    case (jlvm, file) =>
      IO {
        file.calls.foldLeft(expect.same(callNames, file.calls.map(_.name).toVector).and(expect.same(7, refusals.size))) { (acc, c) =>
          val p = call(c)
          val s = right(ProvedCall.statement(jlvm, p))
          val refusal = jlvm.evaluate(p.program, p.data, p.env, Config(limit = GasLimit.of(c.gasLimit))).result.left.toOption
          val encoded = right(ProvedCall.publicValues(s))
          acc
            .and(expect.same(refusals.get(c.name), refusal))
            .and(expect(c.statement == json(s), s"${c.name}: the statement is ${json(s).noSpaces}, the file's ${c.statement.noSpaces}"))
            .and(
              expect(c.publicValues == encoded, s"${c.name}: the public values are ${encoded.toHex}, the file's ${c.publicValues.toHex}")
            )
            .and(expect.same(Right(s), ProvedCall.decodeStatement(c.publicValues)))
        }
      }
  }

  /**
   * `field` of `s` changed: an integer's low bit flipped, a digest's first byte's, and an outcome made another (a
   * result's digest with its first byte's low bit flipped; an error, the result of 32 zero bytes).
   */
  private def mutated(s: zk.ZkJlvmStatement, field: Field): zk.ZkJlvmStatement = {
    def flip(b: ByteVector) = b.update(0, (b(0) ^ 1).toByte)
    field match {
      case Field.Language => s.copy(language = s.language ^ 1)
      case Field.Schedule => s.copy(schedule = s.schedule ^ 1)
      case Field.Program  => s.copy(program = flip(s.program))
      case Field.Input    => s.copy(input = flip(s.input))
      case Field.Bindings => s.copy(bindings = flip(s.bindings))
      case Field.GasLimit => s.copy(gasLimit = s.gasLimit ^ 1)
      case Field.GasUsed  => s.copy(gasUsed = s.gasUsed ^ 1)
      case Field.Outcome =>
        s.copy(outcome = s.outcome match {
          case zk.ZkJlvmResult(r) => zk.ZkJlvmResult(flip(r))
          case _: zk.ZkJlvmError  => zk.ZkJlvmResult(ByteVector.low(32))
        })
    }
  }

  /** The refusal of `committed` for a call whose statement is `s`, at `field`. */
  private def mismatch(s: zk.ZkJlvmStatement, committed: zk.ZkJlvmStatement, field: Field): Mismatch = field match {
    case Field.Language => Mismatch.Language(s.language, committed.language)
    case Field.Schedule => Mismatch.Schedule(s.schedule, committed.schedule)
    case Field.Program  => Mismatch.Program(s.program, committed.program)
    case Field.Input    => Mismatch.Input(s.input, committed.input)
    case Field.Bindings => Mismatch.Bindings(s.bindings, committed.bindings)
    case Field.GasLimit => Mismatch.GasLimit(s.gasLimit, committed.gasLimit)
    case Field.GasUsed  => Mismatch.GasUsed(s.gasUsed, committed.gasUsed)
    case Field.Outcome  => Mismatch.Outcome(s.outcome, committed.outcome)
  }

  test("checkStatement accepts each call's public values and refuses each field changed, naming it, with both values") {
    case (jlvm, file) =>
      IO {
        val checked = for {
          c     <- file.calls
          field <- Field.values.toList
        } yield (c, field)
        val accepted = file.calls.foldLeft(success) { (acc, c) =>
          acc.and(expect.same(ProvedCall.decodeStatement(c.publicValues), ProvedCall.checkStatement(jlvm, call(c), c.publicValues)))
        }
        checked.foldLeft(expect.same(80, checked.size).and(accepted)) {
          case (acc, (c, field)) =>
            val s = right(ProvedCall.decodeStatement(c.publicValues))
            val changed = mutated(s, field)
            val m = mismatch(s, changed, field)
            acc
              .and(expect.same(field, m.field))
              .and(
                expect.same(Left(Refusal.Mismatch(m)), ProvedCall.checkStatement(jlvm, call(c), right(ProvedCall.publicValues(changed))))
              )
        }
      }
  }

  /** The order checkStatement compares the fields in: those the call alone gives, the cheapest first, then its run's. */
  private val checkOrder =
    Vector(Field.Language, Field.Schedule, Field.GasLimit, Field.Program, Field.Input, Field.Bindings, Field.GasUsed, Field.Outcome)

  test("checkStatement refuses the first field in its order that differs") {
    case (jlvm, file) =>
      IO {
        file.calls.foldLeft(expect.same(Field.values.toSet, checkOrder.toSet).and(expect.same(8, checkOrder.size))) { (acc, c) =>
          val s = right(ProvedCall.decodeStatement(c.publicValues))
          checkOrder.indices.foldLeft(acc) { (acc, k) =>
            // every field from the k-th in the check's order on changed: the k-th is refused
            val changed = checkOrder.drop(k).foldLeft(s)(mutated)
            val want = Refusal.Mismatch(mismatch(s, changed, checkOrder(k)))
            acc.and(expect.same(Left(want), ProvedCall.checkStatement(jlvm, call(c), right(ProvedCall.publicValues(changed)))))
          }
        }
      }
  }

  test("a call the guest cannot read, or public values that are not a statement, are refused with their typed case") {
    case (jlvm, file) =>
      IO {
        val c = call(file.calls.head)
        val surrogate = "\ud800"
        val trailing = file.calls.head.publicValues :+ 0.toByte
        val max = ProvedCall.MaxGasLimit
        val over = right(ProvedCall.statement(jlvm, c.copy(gasLimit = max)))
        val heavy = (1 to 40).foldLeft[CanonicalValue](CNull)((v, _) => right(CanonicalValue.array(Vector(v, v))))
        val ceiling = Cbor.TooLarge(Cbor.MaxEncodedBytes)
        Vector(
          // the gas limit, a caller's 64-bit unsigned integer, before the public values are read
          // named by its sign and its magnitude's bit length, never its digits
          expect.same(Left(NoStatement.GasLimit(true, 1)), ProvedCall.statement(jlvm, c.copy(gasLimit = -1))),
          expect.same(Left(NoStatement.GasLimit(false, 65)), ProvedCall.statement(jlvm, c.copy(gasLimit = max + 1))),
          expect.same(Left(NoStatement.GasLimit(false, 4097)), ProvedCall.statement(jlvm, c.copy(gasLimit = BigInt(1) << 4096))),
          expect.same(
            Left(Refusal.NoStatement(NoStatement.GasLimit(false, 65))),
            ProvedCall.checkStatement(jlvm, c.copy(gasLimit = max + 1), ByteVector(0xff))
          ),
          // 2^64 - 1 is a limit: the guest reads it, and it is `Limit`, with no gas used, whatever the program
          expect.same(zk.ZkJlvmError(xyz.kd5ujc.models.jlvm_errors.JlvmErrorKind.Limit, None, None), over.outcome),
          expect.same((max, BigInt(0)), (over.gasLimit, over.gasUsed)),
          expect.same(Right(over), ProvedCall.checkStatement(jlvm, c.copy(gasLimit = max), right(ProvedCall.publicValues(over)))),
          // a binding name that is not text: no CBOR encodes it
          expect.same(
            Left(NoStatement.BindingName(Preview.of(surrogate), CanonicalError.UnpairedSurrogate)),
            ProvedCall.statement(jlvm, c.copy(env = c.env + (surrogate -> CNull)))
          ),
          // of two names that are not text, the first in code-point order, a lone surrogate its own code point
          expect.same(
            Left(NoStatement.BindingName(Preview.of(surrogate), CanonicalError.UnpairedSurrogate)),
            ProvedCall.statement(jlvm, c.copy(env = c.env + (surrogate -> CNull) + (("\ue000" + surrogate) -> CNull)))
          ),
          // a value whose commitment passes the ceiling, refused where its digest is computed
          expect.same(Left(NoStatement.Input(ceiling)), ProvedCall.statement(jlvm, c.copy(data = heavy))),
          expect.same(
            Left(Refusal.NoStatement(NoStatement.Input(ceiling))),
            ProvedCall.checkStatement(jlvm, c.copy(data = heavy), file.calls.head.publicValues)
          ),
          expect.same(
            Left(NoStatement.BindingValue(Preview.of("x"), ceiling)),
            ProvedCall.statement(jlvm, c.copy(env = c.env + ("x" -> heavy)))
          ),
          expect.same(
            Left(Refusal.PublicValues(Undecodable.Cbor(CanonicalError.TrailingBytes(file.calls.head.publicValues.size)))),
            ProvedCall.checkStatement(jlvm, c, trailing)
          ),
          expect.same(
            Left(
              Refusal.PublicValues(
                Undecodable.Statement(DecodeFailure(Nil, DecodeReason.ExpectedType(Vector(ValueKind.Map), ValueKind.Null)))
              )
            ),
            ProvedCall.checkStatement(jlvm, c, ByteVector(0xf6))
          )
        ).reduce(_ and _)
      }
  }

  test("a name the bindings hold twice, as two keys, is refused") {
    case (jlvm, file) =>
      IO {
        val row = file.calls.head
        val c = call(row)
        // an ordering that tells apart two strings of the same text, the first before the second, so the map holds both
        val (first, second) = (String.valueOf(Array('x')), String.valueOf(Array('x')))
        val byIdentity: Ordering[String] = (a, b) =>
          (a.compareTo(b), a eq b, a eq first) match {
            case (0, true, _)   => 0
            case (0, false, f)  => if (f) -1 else 1
            case (byText, _, _) => byText
          }
        val twice = TreeMap(first -> CNull, second -> CNull)(using byIdentity)
        val duplicate = NoStatement.DuplicateBinding(Preview.of("x"))
        expect
          .same(2, twice.size)
          .and(expect.same(Left(duplicate), ProvedCall.statement(jlvm, c.copy(env = twice))))
          .and(expect.same(Left(Refusal.NoStatement(duplicate)), ProvedCall.checkStatement(jlvm, c.copy(env = twice), row.publicValues)))
          // no name past the first found again is read: the names may go on without end
          .and(expect.same(Left(duplicate), ProvedCall.distinctNames(LazyList("x", "x") #::: LazyList.from(0).map(_.toString))))
      }
  }

  test("public values whose outcome is no error's record are refused, even in their canonical encoding") {
    case (jlvm, file) =>
      IO {
        val row = file.calls.head
        val s = right(ProvedCall.decodeStatement(row.publicValues))
        val hash = Some(zk.ZkJlvmHashCause(HashErrorKind.InvalidLength))
        val impossible = Vector(
          zk.ZkJlvmError(JlvmErrorKind.Type, None, None),
          zk.ZkJlvmError(JlvmErrorKind.Limit, Some(JlvmSite.Var), None),
          zk.ZkJlvmError(JlvmErrorKind.Arity, Some(JlvmSite.Var), hash),
          zk.ZkJlvmError(JlvmErrorKind.OutOfGas, None, hash)
        )
        val possible =
          Vector(zk.ZkJlvmError(JlvmErrorKind.Crypto, Some(JlvmSite.Var), hash), zk.ZkJlvmError(JlvmErrorKind.Limit, None, None))
        val refused = impossible.map { record =>
          val bytes = right(ProvedCall.publicValues(s.copy(outcome = record)))
          expect
            .same(Left(Undecodable.ErrorRecord(record)), ProvedCall.decodeStatement(bytes))
            .and(
              expect.same(Left(Refusal.PublicValues(Undecodable.ErrorRecord(record))), ProvedCall.checkStatement(jlvm, call(row), bytes))
            )
        }
        val decoded = possible.map { record =>
          val changed = s.copy(outcome = record)
          expect.same(Right(changed), ProvedCall.decodeStatement(right(ProvedCall.publicValues(changed))))
        }
        (refused ++ decoded).reduce(_ and _)
      }
  }

  test("a statement's domain tags satisfy the tag grammar and are distinct") {
    case _ =>
      IO {
        ProvedCall.Tags
          .foldLeft(expect.same(5, ProvedCall.Tags.distinct.size))((acc, t) => acc.and(expect(DomainTag(t).isRight, s"$t is a domain tag")))
      }
  }

  private def verify(jlvm: Jlvm, vkey: ByteVector, public: ByteVector, proof: ByteVector): Either[JlvmError, CanonicalValue] =
    Parser
      .parse(s"""{"groth16_verify": ["0x${vkey.toHex}", "0x${public.toHex}", "0x${proof.toHex}"]}""")
      .flatMap(p => jlvm.evaluate(p, CNull, Map.empty, Config()).result)

  test("each pinned Groth16 proof verifies through groth16_verify under the guest's key, and only for its public values") {
    case (jlvm, file) =>
      val proved = file.calls.flatMap(c => c.proofBytes.map(c -> _))
      IO {
        proved.foldLeft(expect.same(provedNames, proved.map(_._1.name).toVector)) {
          case (acc, (c, proof)) =>
            // read at intake: the public values are non-empty and the key 32 bytes
            val flipped = c.publicValues.update(c.publicValues.size - 1, (c.publicValues.last ^ 1).toByte)
            val otherKey = file.programVKey.update(31, (file.programVKey(31) ^ 1).toByte)
            acc
              .and(expect(verify(jlvm, file.programVKey, c.publicValues, proof) == Right(CBool(true)), s"${c.name}: verifies"))
              .and(expect(verify(jlvm, file.programVKey, flipped, proof) == Right(CBool(false)), s"${c.name}: not other bytes"))
              .and(expect(verify(jlvm, otherKey, c.publicValues, proof) == Right(CBool(false)), s"${c.name}: not under another key"))
        }
      }
  }

  test("the file's byte fields are read once, with a typed refusal naming the call and field") {
    case _ =>
      IO {
        def call(values: String, proof: Option[String]) = RawCall("c", "{}", "{}", None, 1L, Json.Null, values, proof)
        val key = "00" * 32
        def schema(call: Option[Int], field: ZkJlvmField, reason: DecodeReason) =
          FixtureShape.ZkJlvmSchema(call, field, DecodeFailure(Nil, reason))
        def length(actual: Long, width: Int) = DecodeReason.TextLength(actual, width, Some(width))
        def digits(t:      String) = DecodeReason.PatternMismatch(TextPattern.Hex, Preview.of(t))
        val (vk, proof) = (ZkJlvmField.ProgramVKey, ZkJlvmField.ProofBytes)
        val cases = Vector(
          // a fixed-width field's length first, as its sized pattern reads it, then its digits
          RawFile("zz", Nil)                                   -> schema(None, vk, length(2, 64)),
          RawFile("00" * 31, Nil)                              -> schema(None, vk, length(62, 64)),
          RawFile("0" * 63, Nil)                               -> schema(None, vk, length(63, 64)),
          RawFile("zz" * 32, Nil)                              -> schema(None, vk, digits("zz" * 32)),
          RawFile("AB" * 32, Nil)                              -> schema(None, vk, digits("AB" * 32)),
          RawFile("\ud800", Nil)                               -> FixtureShape.ZkJlvmSchema(None, vk, CanonicalError.UnpairedSurrogate),
          RawFile(key, List(call("01", None), call("", None))) -> FixtureShape.ZkJlvmEmpty(1, ZkJlvmField.PublicValues),
          RawFile(key, List(call("0g", None)))                 -> FixtureShape.ZkJlvmHex(Some(0), ZkJlvmField.PublicValues),
          RawFile(key, List(call("01", Some("zz"))))           -> schema(Some(0), proof, length(2, 712)),
          RawFile(key, List(call("01", Some("00" * 355))))     -> schema(Some(0), proof, length(710, 712)),
          RawFile(key, List(call("01", Some("zz" * 356))))     -> schema(Some(0), proof, digits("zz" * 356))
        )
        cases
          .foldLeft(expect.same(11, cases.size)) { case (acc, (raw, shape)) => acc.and(expect.same(Left(shape), resolve(raw))) }
          .and(expect.same(Right(ByteVector.low(32)), resolve(RawFile(key, Nil)).map(_.programVKey)))
          .and(
            expect.same(
              Right(List(Some(ByteVector.low(356)))),
              resolve(RawFile(key, List(call("01", Some("00" * 356))))).map(_.calls.map(_.proofBytes))
            )
          )
      }
  }

  test("docs/specs/zk-jlvm.md embeds shared/schemas/zk-jlvm.cddl verbatim") {
    case _ =>
      IO.blocking {
        val read = (p: java.nio.file.Path) => new String(Files.readAllBytes(p), UTF_8)
        val schema = read(Paths.get("shared", "schemas", "zk-jlvm.cddl")).trim
        val blocks = "(?s)```cddl\\n(.*?)```".r.findAllMatchIn(read(Paths.get("docs", "specs", "zk-jlvm.md"))).map(_.group(1).trim).toList
        expect(blocks.contains(schema), "the spec's cddl block is the schema")
      }
  }
}
