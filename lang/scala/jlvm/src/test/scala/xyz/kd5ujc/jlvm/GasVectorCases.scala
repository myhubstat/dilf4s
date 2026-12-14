package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}

import xyz.kd5ujc.core.canonical.Cbor
import xyz.kd5ujc.test.{fixture, fixtureAt, unexpected}

import io.circe.Json
import io.circe.syntax._
import scodec.bits.ByteVector

/**
 * The gas an evaluation's reads of a program and data take before it runs (jlvm.md §7, "Inputs and results"): what a
 * row whose limit was chosen before inputs were charged is offset by, so that it runs out where it did.
 */
object InputChargesOf {

  def apply(program: Input, data: Input, schedule: GasSchedule = GasSchedule.Latest): Gas = {
    val meter = new Reading.Meter(schedule.io.getOrElse(IoCharges.Free), GasLimit.Max.amount)
    (for {
      (charged, measured, _) <- Reading.programBytes(meter, Reading.Taken.Nothing, Reading.GivenProgram.Source(program))
      withData               <- Reading.dataBytes(meter, charged, Reading.GivenData.Source(data))
      (_, afterProgram)      <- Reading.program(meter, withData, measured, Kernels.Default)
      (_, afterData)         <- Reading.data(meter, afterProgram, Reading.GivenData.Source(data))
    } yield afterData.used).fixture
  }

  /** A program's text and data's text. */
  def text(program: String, data: String): Gas = apply(Input.Text(program), Input.Text(data))
}

/**
 * Writes `vectors/jlvm_gas_cases.json`: metakit's out-of-gas cases at its own limits offset by each case's input
 * charges ([[InputChargesOf]]), so each runs out at the charge it did under metakit's accounting of the run alone;
 * dilf4s's boundaries, each case at its cost and one less, the result's charge included; and the input charges
 * (jlvm.md §7, "Inputs and results"): per byte of text (UTF-8) or of an encoding, each rational an encoding holds and
 * each exponent a text holds, each taken where §7 places it among the readers' refusals, and an evaluation's order.
 * The file regenerates identically (`GeneratedInputsSuite` checks it): `tools/sbt "jlvm/Test/runMain
 * xyz.kd5ujc.jlvm.GasVectorCases"`, then `JlvmVectorGen`.
 */
object GasVectorCases extends IOApp {

  val path: Path = Paths.get("lang", "scala", "jlvm", "src", "test", "resources", "vectors", "jlvm_gas_cases.json")

  /** A row: the program's and the data's text, and the bytes the evaluation is given instead when they are set. */
  final case class Row(
    name:        String,
    program:     String,
    data:        String,
    gasLimit:    Option[Long] = None,
    programCbor: Option[ByteVector] = None,
    dataCbor:    Option[ByteVector] = None
  ) {
    def input: JlvmVectors.Input =
      JlvmVectors.Input(name, program, data, None, None, gasLimit, None, programCbor.map(_.toHex), dataCbor.map(_.toHex))
  }

  /** metakit's out-of-gas cases (dev de2a856, Apache-2.0), rewritten into the strict surface: name, program, data, limit. */
  private val metakit: List[(String, String, String, Long)] = List(
    (
      "poseidon size pre-charge at 400",
      """{"poseidon":["0x0000000000000000000000000000000000000000000000000000000000000001","0x0000000000000000000000000000000000000000000000000000000000000002"]}""",
      "{}",
      400L
    ),
    ("nested + at metakit's exact cost 27", """{"+":[1,{"+":[2,3]}]}""", "{}", 27L),
    ("nested + one short of metakit's cost, 26", """{"+":[1,{"+":[2,3]}]}""", "{}", 26L),
    ("between the arguments of + at 20", """{"+":[{"*":[3,4]},{"*":[5,6]}]}""", "{}", 20L),
    ("cat size pre-charge at 50", """{"cat":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]}""", "{}", 50L),
    ("var lookup at 2 (metakit gave null for 0 gas)", """{"var":"x"}""", """{"x":42}""", 2L),
    ("inside a map callback at 55", """{"map":[[1,2,3,4,5],{"+":[{"var":""},1]}]}""", "{}", 55L),
    (
      "sigma_verify dlog at 90004",
      """{"sigma_verify":[{"type":"dlog","pk":"0x14e2946f9ea29efcd6c8d3bc8ebce97aff2267495f19207d83a5a278b3d1b6750d6d60e75a6a4aef02b7c664972665bbdfa16ef85493ca2cc449eea611b9ed31"},{"type":"dlog","e":"0xc96165908da06f904b1a9daac294f7da4130bf3ed75e21a94b6baaf90a6d9e","z":"0x00f5311178e486968e899fc065809d9d77c44b1377ec18be8bd25be121546888"},"0x617574686f72697a65207369676d61"]}""",
      "{}",
      90004L
    ),
    (
      "sigma_verify threshold below its base at 44999",
      """{"sigma_verify":[{"type":"threshold","k":2,"children":[{"type":"dlog","pk":"0x269cd333254ed3e0b2dacca39efdfc755962c427865b38014f55e8391f0ec6351f5bf4ac17e85a683492b605b8b011c1552f729c2d2f4f2b9905ae1142e47265"},{"type":"dlog","pk":"0x084acbc3764463d9f4610cfd15a20178b89158c51f696f4ea769fb642a96b6d515b6b027269770c9cc12fdef69835ab90c9c8f74ccf5c9b617000afed90b7a46"},{"type":"dlog","pk":"0x1fa0a2202659aa968e9030366a3441014c930582907664eb1673cb5be60f50911ce712b810322fd3034936730544d99f01061e41720728273be8ffac050f3a79"}]},{"type":"threshold","e":"0xd3dd427463a74db79c807fb3728920c98e45a54056e9fc0fd1a9136ec4b49d","k":2,"children":[{"type":"dlog","e":"0x35c1e6ab658bc31b7284655784dba65de40d0f68749133d413b2b5ee4c53e3","z":"0x11620c90ee41f096679ddfae60d863f8f1524f19c4d55a06579f0ae551514be2"},{"type":"dlog","e":"0x04e511d16fff4af45b884b60852d37fa5ad5ea10121979a24e9f4475cf6161","z":"0x114c1ce2231d68bad070e2be7a4b8d9480d5c9972cd2f5a330ee9f7fabefe348"},{"type":"dlog","e":"0xe2f9b50e69d3c458b58c5184737fb16e309d40383061b6798c84e2f547861f","z":"0x1972f3449633940d0711c75e3462253b410f17cf6d91465713a9dae8e898e44d"}]},"0x617574686f72697a65207369676d61"]}""",
      "{}",
      44999L
    )
  )

  private def metakitRows: List[Row] =
    metakit.map {
      case (name, program, data, limit) =>
        Row(s"${GasCase.MetakitOutOfGas.prefix}$name", program, data, Some(limit + InputChargesOf.text(program, data).value))
    }

  /** A row's cost: the gas it uses at the largest limit, where nothing runs out. */
  private def cost(jlvm: Jlvm, row: Row): Long =
    JlvmVectors.run(jlvm, row.copy(gasLimit = Some(GasLimit.Max.amount.value)).input).gasUsed.value

  /** A row at its cost, which suffices, and at one less, which runs out at its last charge. */
  private def pair(jlvm: Jlvm, row: Row, at: String, short: String): List[Row] = {
    val c = cost(jlvm, row)
    List(row.copy(name = s"${row.name}: $at", gasLimit = Some(c)), row.copy(name = s"${row.name}: $short", gasLimit = Some(c - 1)))
  }

  /**
   * A run that succeeds pays its result's charge last, after the machine's; a run its own refusal ends pays none, so its
   * last charge is the machine's, which lands exactly on the limit at its cost (the machine's `total <= limit`) and runs
   * out one short. Each pair below ends at a charge of another kind: an operation's size charge; a var lookup's; and, in
   * the last of five callbacks, a spread's size charge, taken within the gas left, after its element charge. A
   * callback's own charge is never last before a refusal: its body pays before it can refuse.
   */
  private def refusedAtTheMachine(jlvm: Jlvm): List[Row] =
    List(
      Row(
        s"${GasCase.Boundary.prefix}nested +, refused after the inner +'s size charge",
        """{"+":[1,{"+":[2,{"var":"x"}]}]}""",
        """{"x":"a"}"""
      ),
      Row(s"${GasCase.Boundary.prefix}var lookup of an unbound host name, refused after its charge", """{"var":"$h"}""", "null"),
      Row(
        s"${GasCase.Boundary.prefix}map callback, the fifth refused after its spread's element and size charges",
        """{"map":[[[1],[2],[3],[4],[5,"a"]],{"+":{"var":""}}]}""",
        "null"
      )
    ).flatMap(pair(jlvm, _, "at its cost, refused", "one short, OutOfGas"))

  private def boundaries(jlvm: Jlvm): List[Row] =
    List(
      Row(s"${GasCase.Boundary.prefix}nested +", """{"+":[1,{"+":[2,3]}]}""", "{}"),
      Row(s"${GasCase.Boundary.prefix}var lookup", """{"var":"x"}""", """{"x":42}"""),
      Row(s"${GasCase.Boundary.prefix}map callback", """{"map":[[1,2,3,4,5],{"+":[{"var":""},1]}]}""", "{}"),
      Row(s"${GasCase.Boundary.prefix}a 100-character text, its result charged last", "\"" + "a" * 100 + "\"", "null")
    ).flatMap(pair(jlvm, _, "at its cost", "one short")) ++ refusedAtTheMachine(jlvm)

  private val prefix = "dilf4s input charges: "

  private def encoded(surface: String): ByteVector = Cbor.encode(JsonSurface.parse(surface).fixtureAt(surface)).fixtureAt(surface)

  private def programEncoded(program: String): ByteVector = Parser.parse(program).flatMap(Parser.encode).fixtureAt(program)

  /** A rational `n / 2^k`, odd `n`: its decimal text, which reads as exactly it. */
  private def decimal(n: BigInt, k: Int): String =
    new java.math.BigDecimal(n.bigInteger).divide(new java.math.BigDecimal(BigInt(2).pow(k).bigInteger)).toPlainString

  /** Data given as the canonical encoding of `surface`, to a program that does not read it. */
  private def asData(name: String, surface: String): Row = Row(prefix + name, "true", surface, dataCbor = Some(encoded(surface)))

  /** Data given as `bytes`, which misencode `surface`, to a program that does not read it. */
  private def misencoded(name: String, surface: String, bytes: ByteVector): Row =
    Row(prefix + name, "true", surface, dataCbor = Some(bytes))

  private def inputCharges(jlvm: Jlvm): List[Row] = {
    def row(name: String, program: String, data: String): Row = Row(prefix + name, program, data)
    def at(r:     Row, limit:      Long): Row = r.copy(gasLimit = Some(limit))
    val sum = """{"+":[1,2]}"""
    val cut = programEncoded(sum).dropRight(1)
    val twoFourths = ByteVector(0xd8, 0x1e, 0x82, 0x02, 0x04)
    val oneOverOne = ByteVector(0xd8, 0x1e, 0x82, 0x01, 0x01)
    // [0.5, 1] with its last item's byte made reserved (major type 0, additional information 28)
    val halfThenFault = encoded("[0.5, 1]").dropRight(1) ++ ByteVector(0x1c)
    val bytes = List(
      row("a program's text is charged per byte: compact", sum, "null"),
      row("a program's text is charged per byte: whitespace too", """{ "+" : [ 1 , 2 ] }""", "null"),
      row("data's text is charged per byte: compact", """{"var":"x"}""", """{"x":1}"""),
      row("data's text is charged per byte: whitespace too", """{"var":"x"}""", """{ "x" : 1 }"""),
      row("a program's text is charged per UTF-8 byte: a 2-byte character", "\"é\"", "null"),
      row("a program's text is charged per UTF-8 byte: a 3-byte character", "\"€\"", "null"),
      row("a program's text is charged per UTF-8 byte: a 4-byte character", "\"😀\"", "null"),
      row("data's text is charged per UTF-8 byte: a 4-byte character", """{"var":"x"}""", "{\"x\":\"😀\"}")
    )
    val forms = List(
      row("a program given as its canonical form is charged per byte of it", sum, "null").copy(programCbor = Some(programEncoded(sum))),
      row("data given as its canonical encoding is charged per byte of it", """{"var":"x"}""", """{"x":1}""")
        .copy(dataCbor = Some(encoded("""{"x":1}"""))),
      row("a program and data both given as encodings", """{"var":"x"}""", """{"x":1}""")
        .copy(programCbor = Some(programEncoded("""{"var":"x"}""")), dataCbor = Some(encoded("""{"x":1}"""))),
      row("a rational literal in a program's text pays no rational charge", """{"+":[0.5,1]}""", "null"),
      row("a rational literal in a program's canonical form pays its rational charge", """{"+":[0.5,1]}""", "null")
        .copy(programCbor = Some(programEncoded("""{"+":[0.5,1]}""")))
    )
    val two = BigInt(2)
    val rationals = List(
      asData("a rational whose parts are in their heads counts no limb: (8 + 0 + 0)^2 units", "0.5"),
      asData("a rational's 8-byte head part counts no limb", decimal(two.pow(64) - 1, 1)),
      asData("a rational's 16-byte numerator counts 2 limbs", decimal(two.pow(127) + 1, 1)),
      asData("a rational's 17-byte numerator counts 3 limbs", decimal(two.pow(135) + 1, 1)),
      asData("a rational's 24-byte numerator counts 3 limbs", decimal(two.pow(191) + 1, 1)),
      asData("a rational's 25-byte numerator counts 4 limbs", decimal(two.pow(199) + 1, 1)),
      asData("a rational of two 9-byte bignum parts counts 2 limbs each", decimal(two.pow(64) + 1, 65)),
      asData("a rational's negative bignum numerator counts its 9-byte payload's 2 limbs: -(2^64 + 1)/2", decimal(-(two.pow(64) + 1), 1)),
      row("a rational in data's text pays no rational charge", "true", "0.5")
    ) ++
      pair(
        jlvm,
        misencoded("a rational's charge is taken before its lowest terms are checked", "0.5", twoFourths),
        "at its charge, RationalNotReduced",
        "one short, OutOfGas"
      ) ++
      List(
        misencoded("a rational's shape is checked before its charge: RationalDenominator at the byte charges", "1", oneOverOne)
      ).map(r => at(r, cost(jlvm, r))) ++
      pair(
        jlvm,
        misencoded("a rational, then a reserved byte", "[0.5, 1]", halfThenFault),
        "at the rational's charge, the reserved byte",
        "one short of the rational's charge, OutOfGas"
      )
    val exponents = List(
      row("an exponent is charged per unit of its magnitude: 1e5", "1e5", "null"),
      row("the same value without an exponent: 100000", "100000", "null"),
      row("an exponent of zero is not charged", "1e0", "null"),
      row("a negative exponent is charged by its magnitude: 7e-9999", "7e-9999", "null"),
      row("a literal too wide for a value is refused after its exponent's charge: 9e9999", "9e9999", "null"),
      row("a scale past the bound is refused before any exponent charge: 1e10001", "1e10001", "null"),
      row(
        "an exponent past the scale bound, of a value within it, is charged at the cap of 10,001 units: 0.(5999 zeros)1e12000",
        """{"var":"x"}""",
        "{\"x\":0." + "0" * 5999 + "1e12000}"
      ),
      row("data's exponents are charged", """{"var":"x"}""", """{"x":1e3}""")
    ) ++
      pair(
        jlvm,
        row("an exponent's charge in data is taken before the number is converted", "true", "9e9999"),
        "at its charge, IntegerTooWide",
        "one short, OutOfGas"
      ) ++
      pair(
        jlvm,
        row("an exponent in data, then a syntax fault", "true", "[1e100,]"),
        "at the exponent's charge, the fault",
        "one short, OutOfGas"
      )
    val limits = List(
      at(row("a limit of 0 runs out at the program's bytes", sum, "null"), 0L),
      at(row("a limit of 0 runs out before an encoding cut short is read", sum, "null").copy(programCbor = Some(cut)), 0L)
    ) ++
      pair(
        jlvm,
        row("an encoding cut short is charged its bytes before it is read", sum, "null").copy(programCbor = Some(cut)),
        "at the byte charges, Malformed",
        "one short, OutOfGas"
      ) ++
      List(row("a program's text that is not JSON, at the byte charges, is Malformed", """{"+":[1,2]""", "null")).map(r =>
        at(r, cost(jlvm, r))
      ) ++
      pair(
        jlvm,
        row("data's text that is not JSON is charged its bytes before it is read", "true", "{"),
        "at the byte charges, Malformed",
        "one short, OutOfGas"
      )
    val order = List(
      row("the program is read before the data: both not JSON, the program's refusal", """{"+":[1,2]""", "{"),
      row(
        "the data is read before the program compiles: data not JSON, a program that binds a name twice",
        """{"let":[[["x",1],["x",2]],1]}""",
        "{"
      ),
      row("a program that does not compile uses its input charges", """{"let":[[["x",1],["x",2]],1]}""", "null")
    )
    bytes ++ forms ++ rationals ++ exponents ++ limits ++ order
  }

  /**
   * A row's program text the parser refuses is refused with that error, whatever the row gives the evaluation: so every
   * reader of `jlvm_parse_refusals_v3.tsv` sees the row's own outcome. And a row's text is the surface its bytes encode.
   */
  private def checked(jlvm: Jlvm, rows: List[Row]): List[Row] =
    rows.map { r =>
      val outcome = JlvmVectors.run(jlvm, r.input)
      Parser
        .parse(r.program)
        .left
        .toOption
        .foreach(e => if (outcome.result != Left(e) || r.programCbor.isDefined) unexpected(outcome, r.name))
      r.programCbor.filter(b => Parser.decode(b).isRight).foreach(b => if (b != programEncoded(r.program)) unexpected(b, r.name))
      r.dataCbor.filter(b => Cbor.decode(b).isRight).foreach(b => if (b != encoded(r.data)) unexpected(b, r.name))
      r
    }

  private def render(rows: List[Row]): String =
    Json
      .obj(
        "source" -> ("metakit dev de2a856 (Apache-2.0): the out-of-gas cases of src/test/resources/conformance/gas_test_vectors.json " +
        "at their own gas limits, offset by each case's input charges and rewritten into the strict surface; dilf4s's own " +
        "boundaries (a case's cost, and one less); and the input charges (GasVectorCases)").asJson,
        "cases" -> rows.map { r =>
          Json.fromFields(
            List("name" -> r.name.asJson, "program" -> r.program.asJson, "data" -> r.data.asJson) ++
            r.gasLimit.map(l => "gasLimit" -> l.asJson) ++
            r.programCbor.map(b => "programCbor" -> b.toHex.asJson) ++
            r.dataCbor.map(b => "dataCbor" -> b.toHex.asJson)
          )
        }.asJson
      )
      .spaces2 + "\n"

  /** The file's exact bytes, as this generator writes them. */
  def rendered(jlvm: Jlvm): String = render(checked(jlvm, metakitRows ++ boundaries(jlvm) ++ inputCharges(jlvm)))

  def run(args: List[String]): IO[ExitCode] =
    Jlvm
      .reference[IO]
      .map(rendered)
      .flatMap(text => IO.blocking(Files.write(path, text.getBytes(UTF_8))))
      .as(ExitCode.Success)
}
