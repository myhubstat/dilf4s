package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Files

import cats.effect.{ExitCode, IO, IOApp}

import xyz.kd5ujc.test.FixtureFault

import weaver.SimpleIOSuite

/**
 * Schedule v3's input and result charges as docs/specs/jlvm.md §7 states them, between two markers: [[IoChargesSuite]]
 * fails when they are stale. Regenerate with `tools/sbt "jlvm/Test/runMain xyz.kd5ujc.jlvm.IoChargesGen"`. Rust's
 * `io_charges` test and TypeScript's `io-charges.test.ts` render the same line from their own constants.
 */
object IoChargesTable {

  val Begin: String = "<!-- io-charges: generated from IoCharges.V3 by IoChargesGen; do not edit -->"
  val End: String = "<!-- io-charges: end -->"

  def render(io: IoCharges): String = {
    val rates = List(
      "programByte"         -> io.programByte,
      "dataByte"            -> io.dataByte,
      "inputRationalLimbs2" -> io.inputRationalLimbs2,
      "literalExponent"     -> io.literalExponent,
      "resultNode"          -> io.resultNode,
      "resultByte"          -> io.resultByte
    )
    List(
      Begin,
      "",
      "Schedule v3, inputs and results: " + rates.map { case (k, g) => s"`$k` ${g.value}" }.mkString(", ") + ".",
      "",
      End
    ).mkString("\n")
  }

  def replaced(spec: String, block: String): Option[String] = {
    val (b, e) = (spec.indexOf(Begin), spec.indexOf(End))
    Option.when(b >= 0 && e > b)(spec.substring(0, b) + block + spec.substring(e + End.length))
  }
}

object IoChargesGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    GasTable.read.flatMap { spec =>
      IO.fromOption(IoChargesTable.replaced(spec, IoChargesTable.render(IoCharges.V3)))(
        FixtureFault.Absent(s"io-charges markers in ${GasTable.path}")
      ).flatMap(s => IO.blocking(Files.write(GasTable.path, s.getBytes(UTF_8))))
    }.as(ExitCode.Success)
}

object IoChargesSuite extends SimpleIOSuite {

  test("the spec's input and result charges are IoCharges.V3") {
    GasTable.read.map { spec =>
      expect(
        IoChargesTable.replaced(spec, IoChargesTable.render(IoCharges.V3)).contains(spec),
        s"${GasTable.path}'s io-charges block is stale; regenerate with: tools/sbt \"jlvm/Test/runMain xyz.kd5ujc.jlvm.IoChargesGen\""
      )
    }
  }

  pureTest("a program pays programByte per byte, and the data dataByte per byte") {
    expect
      .eql(0L, IoCharges.V3.program(0L).value)
      .and(expect.eql(208L * 4096L, IoCharges.V3.program(4096L).value))
      .and(expect.eql(Gas.Max.value, IoCharges.V3.program(Long.MaxValue).value))
      .and(expect.eql(0L, IoCharges.V3.data(0L).value))
      .and(expect.eql(49L * 4096L, IoCharges.V3.data(4096L).value))
      .and(expect.eql(Gas.Max.value, IoCharges.V3.data(Long.MaxValue).value))
  }

  pureTest("a rational pays per unit of its squared limbs: gcd limbs, none for a head's part, a bignum's rounded up") {
    // (numerator bytes, denominator bytes, limbs): a part of at most 8 bytes, in its head, counts 0 limbs; a bignum's
    // payload of 8k + 1 to 8k + 8 bytes k + 1 (at least 9 bytes, 2 limbs); a maximal rational's two 33,219-bit parts,
    // 4,153 bytes each, 520 each. Rust's and TypeScript's tests pin the same edges
    val edges = List(
      (0L, 0L, 8L),
      (1L, 0L, 8L),
      (2L, 0L, 8L),
      (4L, 0L, 8L),
      (8L, 0L, 8L),
      (8L, 8L, 8L),
      (9L, 0L, 10L),
      (16L, 0L, 10L),
      (17L, 0L, 11L),
      (0L, 9L, 10L),
      (8L, 9L, 10L),
      (9L, 16L, 12L),
      (16L, 17L, 13L),
      (4152L, 4152L, 1046L),
      (4153L, 4153L, 1048L),
      (4160L, 4160L, 1048L),
      (-1L, -8L, 8L)
    )
    edges.map { case (n, d, limbs) => expect.same((n, d, 5L * limbs * limbs), (n, d, IoCharges.V3.rational(n, d).value)) }
      .reduce(_ and _)
      .and(expect.eql(Gas.Max.value, IoCharges.V3.rational(Long.MaxValue, Long.MaxValue).value))
  }

  pureTest("literals pay literalExponent per unit of exponent magnitude") {
    expect
      .eql(6L * 503L * 9999L, IoCharges.V3.exponents(503L * 9999L).value)
      .and(expect.eql(Gas.Max.value, IoCharges.V3.exponents(Long.MaxValue).value))
  }

  pureTest("a result pays resultNode per node and resultByte per byte of its encoding") {
    expect
      .eql(27L, IoCharges.V3.result(1L, 1L).value)
      .and(expect.eql(25L * 3L + 2L * 165000000L, IoCharges.V3.result(3L, 165000000L).value))
      .and(expect.eql(Gas.Max.value, IoCharges.V3.result(Long.MaxValue, 0L).value))
      .and(expect.eql(Gas.Max.value, IoCharges.V3.result(0L, Long.MaxValue).value))
  }
}

/**
 * A schedule with [[IoCharges]] charges the returned value per node, from its cached count, then per byte of its
 * encoding, last, measured only as far as the gas left after the node charge pays for. These run schedule v3's operations with its result rate alone, against the same operations with
 * none, so the inputs' charges do not move the gas compared.
 */
object IoChargesEvaluationSuite extends weaver.IOSuite {

  import cats.effect.Resource

  import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor}
  import xyz.kd5ujc.test.fixture

  type Res = Jlvm
  def sharedResource: Resource[IO, Jlvm] = Resource.eval(Jlvm.load[IO])

  /** Schedule v3's operations with no input or result charge: the baseline the result charge is measured against. */
  private val NoIo = GasSchedule.V3.copy(io = None)

  /** Schedule v3's operations with its result charge alone, so the inputs' charges do not move the gas compared. */
  private val WithIo =
    GasSchedule.V3.copy(io = Some(IoCharges.Free.copy(resultNode = IoCharges.V3.resultNode, resultByte = IoCharges.V3.resultByte)))
  private val Limit = GasLimit.Default.amount.value

  private def program(json: String): Program = Parser.parse(json).fixture
  private def text(s:       String): CanonicalValue = CanonicalValue.text(s).fixture

  /** 60 texts, then `[acc, acc]` `doublings` times: shared, so cheap to build, and its encoding doubles each time. */
  private def doubled(doublings: Int): CanonicalValue =
    (1 to doublings).foldLeft(CanonicalValue.array(Vector.fill(60)(text("abcdefgh"))).fixture)((acc, _) =>
      CanonicalValue.array(Vector(acc, acc)).fixture
    )

  private def run(jlvm: Jlvm, data: CanonicalValue, schedule: GasSchedule, limit: Long = Limit): Outcome =
    jlvm.evaluate(program("""{"var":""}"""), data, Map.empty, Config(limit = GasLimit(Gas(limit)), schedule = schedule))

  test("a result whose encoding the gas left pays for exactly passes; one gas less is OutOfGas, measured from its length") { jlvm =>
    IO {
      val data = doubled(2)
      val used = run(jlvm, data, NoIo).gasUsed.value
      val bytes = Cbor.encode(data).map(_.size).fixture
      val charge = 25L * data.nodes + 2L * bytes
      val exact = run(jlvm, data, WithIo, used + charge)
      val short = run(jlvm, data, WithIo, used + charge - 1L)
      expect
        .same(4L * 61L + 3L, data.nodes)
        .and(expect(data.weight < bytes, s"the weight ${data.weight} fits under the $bytes-byte budget, so the length is measured"))
        .and(expect.same(Right(data), exact.result))
        .and(expect.eql(used + charge, exact.gasUsed.value))
        .and(expect.same(Left(JlvmError.OutOfGas(used + charge, used + charge - 1L)), short.result))
        .and(expect.eql(used + charge - 1L, short.gasUsed.value))
    }
  }

  test("a result within the gas left pays resultNode per node and resultByte per byte of its encoding") { jlvm =>
    IO {
      val data = doubled(2)
      val v1 = run(jlvm, data, NoIo)
      val v2 = run(jlvm, data, WithIo)
      val bytes = Cbor.encode(data).map(_.size).fixture
      expect
        .same(Right(data), v1.result)
        .and(expect.same(Right(data), v2.result))
        .and(expect.eql(v1.gasUsed.value + 25L * data.nodes + 2L * bytes.toLong, v2.gasUsed.value))
    }
  }

  test("a shared result whose encoding the gas left cannot pay for is OutOfGas, one byte past what it pays for") { jlvm =>
    IO {
      val data = doubled(13)
      val v1 = run(jlvm, data, NoIo)
      val v2 = run(jlvm, data, WithIo)
      val walked = 25L * data.nodes
      val payable = (Limit - v1.gasUsed.value - walked) / 2L
      expect
        .same(Right(data), v1.result)
        .and(expect(v1.gasUsed.value + walked <= Limit, s"the gas left pays the node charge $walked"))
        .and(
          expect(Cbor.encodedLengthWithin(data, payable).isLeft, s"the encoding is longer than the $payable bytes the gas left pays for")
        )
        .and(expect.same(Left(JlvmError.OutOfGas(v1.gasUsed.value + walked + 2L * (payable + 1L), Limit)), v2.result))
        .and(expect.eql(Limit, v2.gasUsed.value))
    }
  }

  test("a result whose node charge alone is over the gas left is OutOfGas at that charge, its encoding not measured") { jlvm =>
    IO {
      val data = doubled(14)
      val v1 = run(jlvm, data, NoIo)
      val v2 = run(jlvm, data, WithIo)
      val walked = 25L * data.nodes
      expect
        .same(Right(data), v1.result)
        .and(expect.same(16384L * 61L + 16383L, data.nodes))
        .and(expect(v1.gasUsed.value + walked > Limit, s"the node charge $walked is over the gas left"))
        .and(expect.same(Left(JlvmError.OutOfGas(v1.gasUsed.value + walked, Limit)), v2.result))
        .and(expect.eql(Limit, v2.gasUsed.value))
    }
  }

  test("a lone surrogate in a program's or the data's text is charged as WTF-8 counts it, 3 bytes, before the text is read") { jlvm =>
    IO {
      val io = IoCharges.V3
      // each text's WTF-8 length, by hand: `["` 2, the surrogate 3, `"]` 2 is 7; `"` 1, 3, `x"` 2 is 6;
      // `{"cat":["a","` 13, 3, `"]}` 3 is 19; `null` and `true` 4
      def charged(programBytes: Long, dataBytes: Long): Long = io.program(programBytes).value + io.data(dataBytes).value
      def ran(program: String, data: String, limit: Long): Outcome =
        jlvm.evaluate(Input.Text(program), Input.Text(data), Map.empty, Config(limit = GasLimit(Gas(limit))))
      val program = JlvmError.Malformed(JlvmError.MalformedReason.Canonical(CanonicalError.UnpairedSurrogate))
      val data = JlvmError.Malformed(JlvmError.MalformedReason.Data(CanonicalError.UnpairedSurrogate))
      // each at its charge, refused as it is read, and one gas short, out of gas at the data's byte charge
      val atAndShort = List(
        ("[\"\ud800\"]", "null", charged(7, 4), program),
        ("{\"cat\":[\"a\",\"\ud800\"]}", "null", charged(19, 4), program),
        ("true", "[\"\ud800\"]", charged(4, 7), data)
      )
      val compiled = charged(7, 0)
      atAndShort
        .foldLeft(expect.same(Outcome(Gas(charged(6, 4)), Left(program)), ran("\"\udc00x\"", "null", charged(6, 4)))) {
          case (acc, (p, d, at, refusal)) =>
            acc
              .and(expect.same(Outcome(Gas(at), Left(refusal)), ran(p, d, at)))
              .and(expect.same(Outcome(Gas(at - 1), Left(JlvmError.OutOfGas(at, at - 1))), ran(p, d, at - 1)))
        }
        .and(
          expect
            .same(Left(Refused(program, Gas(compiled))), Compiled.read(Input.Text("[\"\ud800\"]"), GasLimit(Gas(compiled))).map(_ => ()))
        )
        .and(
          expect.same(
            Left(Refused(JlvmError.OutOfGas(compiled, compiled - 1), Gas(compiled - 1))),
            Compiled.read(Input.Text("[\"\ud800\"]"), GasLimit(Gas(compiled - 1))).map(_ => ())
          )
        )
    }
  }

  test("a failure pays no result charge") { jlvm =>
    IO {
      val failing = program("""{"/":[1,0]}""")
      val v1 = jlvm.evaluate(failing, CanonicalValue.CNull, Map.empty, Config(schedule = NoIo))
      val v2 = jlvm.evaluate(failing, CanonicalValue.CNull, Map.empty, Config(schedule = WithIo))
      expect(v1.result.isLeft, "1/0 fails").and(expect.same(v1.result, v2.result)).and(expect.eql(v1.gasUsed.value, v2.gasUsed.value))
    }
  }
}
