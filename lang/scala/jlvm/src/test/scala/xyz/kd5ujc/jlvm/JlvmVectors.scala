package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp, Resource}
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalError.NotJsonRepresentable
import xyz.kd5ujc.core.canonical.CanonicalJson.RenderError
import xyz.kd5ujc.core.canonical._
import xyz.kd5ujc.core.circe.CanonicalCirce
import xyz.kd5ujc.core.hash.Sha256
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.jlvm_vectors.JlvmSweep
import xyz.kd5ujc.models.{jlvm_errors => views, zk_jlvm => zkModel}
import xyz.kd5ujc.test.{fixture, fixtureAt, unexpected}

import io.circe.syntax._
import io.circe.{Decoder, Json}
import weaver.IOSuite

/**
 * Conformance vectors for docs/specs/jlvm.md: each input case (`vectors/jlvm_cases.json`, a strict program and its data)
 * evaluated with no host bindings, the default limit and the latest schedule, by the production driver.
 */
object JlvmVectors {

  val path: Path = Paths.get("shared", "vectors", "jlvm_v3.json")
  val parseRefusalsPath: Path = Paths.get("shared", "vectors", "jlvm_parse_refusals_v3.tsv")

  def renderParseRefusals(in: Inputs): String =
    in.cases.flatMap(i => Parser.parse(i.program).left.toOption.map(e => s"${i.name}\t${e.kind.wire}\n")).mkString

  /**
   * `env` holds host bindings as JSON surface text, and `built` host bindings too heavy to write out, as `built-value`
   * recipes (shared/schemas/jlvm-vectors.cddl); `gasLimit` replaces the default limit; `sweep` marks a row of the
   * operation sweep (`jlvm-sweep`), which holds no real input. `programCbor` and `dataCbor`, hex, are the bytes the
   * evaluation is given instead of the program's or the data's text, which is then the surface they encode or were cut
   * from.
   */
  final case class Input(
    name:        String,
    program:     String,
    data:        String,
    env:         Option[Map[String, String]],
    built:       Option[Map[String, Json]],
    gasLimit:    Option[Long],
    sweep:       Option[JlvmSweep],
    programCbor: Option[String] = scala.None,
    dataCbor:    Option[String] = scala.None
  ) {

    /** The program as the evaluation is given it. */
    def programInput: xyz.kd5ujc.jlvm.Input = asGiven(program, programCbor)

    /** The data as the evaluation is given it. */
    def dataInput: xyz.kd5ujc.jlvm.Input = asGiven(data, dataCbor)

    private def asGiven(text: String, cbor: Option[String]): xyz.kd5ujc.jlvm.Input =
      cbor.fold(xyz.kd5ujc.jlvm.Input.Text(text))(h => xyz.kd5ujc.jlvm.Input.Cbor(FixtureHex.digits(h).getOrElse(unexpected(h, name))))
  }
  final case class Inputs(source: String, cases: List[Input])

  /** A `jlvm-sweep` read through its generated codec: a fixture that does not decode is a broken input file. */
  private given Decoder[JlvmSweep] =
    Decoder[Json].map(j => CanonicalCirce.fromCirce(j).flatMap(JlvmSweep.codec.decoder.decode).fixtureAt("sweep"))

  given Decoder[Input] =
    Decoder.forProduct9("name", "program", "data", "env", "built", "gasLimit", "sweep", "programCbor", "dataCbor")(Input.apply)
  given Decoder[Inputs] = Decoder.forProduct2("source", "cases")(Inputs.apply)

  /**
   * The metakit-derived cases, then the example contracts' (ContractVectorCases), then metakit's out-of-gas cases at
   * their own gas limits, then the per-operation coverage (OpCoverageCases), the warnings', and one case for each typed
   * reason no other case reaches.
   */
  val files: List[String] =
    List(
      "jlvm_cases.json",
      "jlvm_contract_cases.json",
      "jlvm_gas_cases.json",
      "jlvm_op_cases.json",
      "jlvm_warning_cases.json",
      "jlvm_reason_cases.json"
    )

  private def read(name: String): IO[Inputs] =
    Resource
      .fromAutoCloseable(IO.blocking(getClass.getResourceAsStream(s"/vectors/$name")))
      .use(in => IO.blocking(new String(in.readAllBytes(), UTF_8)))
      .flatMap(text => io.circe.parser.decode[Inputs](text).liftTo[IO])

  val inputs: IO[Inputs] =
    files.traverse(read).map(all => Inputs(all.map(_.source).mkString("; "), all.flatMap(_.cases)))

  /** A case's bindings in code-point order of their names: the order every harness reads them in (`jlvm-vectors.cddl` `env`). */
  def bindingOrder(env: Option[Map[String, String]]): Vector[(String, String)] =
    xyz.kd5ujc.core.canonical.CodePointOrder.sorted(env.getOrElse(Map.empty).toVector)

  /**
   * A case's run: the bindings in code-point order of their names (`jlvm-vectors.cddl` `env`), each read only once those
   * before it are, the first refusal the outcome with no gas; then one evaluation of the program and the data as given
   * (text, or `programCbor` and `dataCbor`), which reads and charges them (jlvm.md §7).
   */
  def run(jlvm: Jlvm, i: Input, driver: Config.Driver = Config.Driver.Direct): Outcome =
    bindingOrder(i.env).traverse { case (k, v) => JsonSurface.parse(v).map(k -> _) }.map { env =>
      // a recipe that does not build is a broken vector file, not an outcome
      val built = i.built.getOrElse(Map.empty).toList.map {
        case (k, b) =>
          k -> CanonicalCirce
            .fromCirce(b)
            .leftMap(BuiltValues.ReadError.Canonical(_))
            .flatMap(BuiltValues.built)
            .fixtureAt(s"${i.name}: $k")
      }
      env ++ built
    }
      .fold(
        e => Outcome(Gas.Zero, Left(e)),
        env => jlvm.evaluate(i.programInput, i.dataInput, env.toMap, Config(limit = limitOf(i), driver = driver))
      )

  /** A case's gas limit: its own, or the default. */
  def limitOf(i: Input): GasLimit = i.gasLimit.fold(GasLimit.Default)(l => GasLimit(Gas(l)))

  private[jlvm] def outcome(o: Outcome): Json =
    o.result.fold(
      e => Json.obj("error" -> wire(e)),
      v =>
        Json
          .obj("cbor" -> xyz.kd5ujc.core.canonical.CanonicalGens.encoded(v).toHex.asJson)
          .deepMerge(surface(v).fold(_ => Json.obj(), t => Json.obj("json" -> t.asJson)))
    )

  /** Why the JSON surface does not show a vector's value: the only refusals a value's surface may have. */
  enum SurfaceOmission {

    /** A rational with no terminating decimal. */
    case NonTerminatingRational

    /** A rational whose terminating decimal is past the digits the JSON surface writes. */
    case OverLongNumber

    /** Text that reads as hex, which would read back as bytes. */
    case HexText
  }

  /** A value's JSON surface, or why the surface does not show it. Any other refusal is a broken generator. */
  def surface(v: CanonicalValue): Either[SurfaceOmission, String] =
    JsonSurface.render(v) match {
      case Right(t)                                        => Right(t)
      case Left(Malformed(MalformedReason.HexTextSurface)) => Left(SurfaceOmission.HexText)
      case Left(Malformed(MalformedReason.Render(RenderError.Canonical(NotJsonRepresentable(NotJson.NonTerminatingRational))))) =>
        Left(SurfaceOmission.NonTerminatingRational)
      case Left(Malformed(MalformedReason.Render(RenderError.Canonical(NotJsonRepresentable(NotJson.OverLongNumber))))) =>
        Left(SurfaceOmission.OverLongNumber)
      case Left(other) => Left(other).fixtureAt("a value's JSON surface")
    }

  /** An error as the vectors record it: its whole wire view (jlvm-errors.cddl), every field of which is normative. */
  def view(e: JlvmError): views.JlvmError = WireProjection[JlvmError, views.JlvmError].wire(e)

  /** An error's view as JSON, through its generated codec. */
  def wire(e: JlvmError): Json = views.JlvmError.codec.encode(view(e)).flatMap(CanonicalCirce.toCirce).fixture

  /** A committed error as `zk_jlvm_v3.json` writes it: `{"error": kind, "op": site, "cause": {family: kind}}`. */
  def committedJson(c: zkModel.ZkJlvmError): Json =
    Json.fromFields(
      List("error" -> c.error.wire.asJson) ++ c.op.map(s => "op" -> s.wire.asJson) ++ c.cause.map(x => "cause" -> committedCause(x))
    )

  private def committedCause(c: zkModel.ZkJlvmCause): Json = c match {
    case zkModel.ZkJlvmSigningCause(kind)        => Json.obj("signing" -> kind.wire.asJson)
    case zkModel.ZkJlvmSigmaCause(kind)          => Json.obj("sigma" -> kind.wire.asJson)
    case zkModel.ZkJlvmZkCause(kind)             => Json.obj("zk" -> kind.wire.asJson)
    case zkModel.ZkJlvmGroth16Cause(kind)        => Json.obj("groth16" -> kind.wire.asJson)
    case zkModel.ZkJlvmVrfCause(kind)            => Json.obj("vrf" -> kind.wire.asJson)
    case zkModel.ZkJlvmHashCause(kind)           => Json.obj("hash" -> kind.wire.asJson)
    case zkModel.ZkJlvmMerkleCause(kind)         => Json.obj("merkle" -> kind.wire.asJson)
    case zkModel.ZkJlvmTrieCause(kind)           => Json.obj("trie" -> kind.wire.asJson)
    case zkModel.ZkJlvmPoseidonCause(kind)       => Json.obj("poseidon" -> kind.wire.asJson)
    case zkModel.ZkJlvmPoseidonMerkleCause(kind) => Json.obj("poseidonMerkle" -> kind.wire.asJson)
  }

  /** The arguments each aliased operation's row applies it to. */
  private def aliasArgs(op: Op): String = op match {
    case Op.Get    => """[{"var": "m"}, "k"]"""
    case Op.Set    => """[{"var": "m"}, "k", 1]"""
    case Op.Unset  => """[{"var": "m"}, "k"]"""
    case Op.Length => """[{"var": "xs"}]"""
    case other     => unexpected(other, "an aliased operation")
  }

  /** Each alias of [[Ops.Aliases]]: what it parses to, its canonical form (the own name) and that form's identity. */
  def aliases: List[Json] =
    Ops.Aliases.toList.sortBy(_._1).map {
      case (alias, op) =>
        val program = s"""{"$alias": ${aliasArgs(op)}}"""
        val own = s"""{"${op.wire}": ${aliasArgs(op)}}"""
        val parsed = Parser.parse(program).fixtureAt(alias)
        Json.obj(
          "alias"   -> alias.asJson,
          "op"      -> op.wire.asJson,
          "program" -> program.asJson,
          "own"     -> own.asJson,
          "cbor"    -> Parser.encode(parsed).map(_.toHex).fixture.asJson,
          "id"      -> Parser.id[Sha256](parsed).map(_.bytes.toHex).fixture.asJson
        )
    }

  def surfaceOf(json:       String): CanonicalValue = JsonSurface.parse(json).fixture
  private def surface(json: String): CanonicalValue = surfaceOf(json)

  /**
   * Canonical forms read as programs (jlvm.md section 1, "Reading a canonical form"), each a value built with shared
   * parts, and the refusal each gets in the normative order: the weight guard before the shape, the shape before the
   * `var` paths, and the paths before the size bound.
   */
  val decodingForms: List[(String, BuiltValues.Built)] = {
    val doubled = BuiltValues.of(surface("1")).wrap(surface("""["$", "$"]"""), 24)
    val nulls = BuiltValues.of(surface("{}")).copies(140000)
    List(
      "an overweight form that is not a map is Limit, before its shape is read" -> doubled,
      "an overweight map with a wrong version is Limit, before its version is read" -> doubled.wrap(
        surface("""{"jlvm": 2, "expr": "$"}""")
      ),
      "a map with a wrong version is Malformed" -> BuiltValues.of(surface("""{"jlvm": 2, "expr": {}}""")),
      // the version's sign and bit length (conformance.md section 8): 0, -1 and -2^64 beside 2 above
      "a map with version 0 is Malformed, by its 0 bits"           -> BuiltValues.of(surface("""{"jlvm": 0, "expr": {}}""")),
      "a map with version -1 is Malformed, negative, by its 1 bit" -> BuiltValues.of(surface("""{"jlvm": -1, "expr": {}}""")),
      "a map with version -2^64 is Malformed, negative, by its 65 bits" ->
      BuiltValues.of(surface("""{"jlvm": -18446744073709551616, "expr": {}}""")),
      "a program too large with a var path that does not parse is Malformed: paths come before the size bound" ->
      nulls.wrap(surface("""{"jlvm": 1, "expr": {"arr": [{"var": "a..b"}, {"arr": "$"}]}}""")),
      "a program too large by its size, 140,000 shared nulls, is Limit" -> nulls.wrap(surface("""{"jlvm": 1, "expr": {"arr": "$"}}""")),
      "a program of shared parts reads as itself" ->
      BuiltValues.of(surface("""{"op": "+", "args": []}""")).copies(3).wrap(surface("""{"jlvm": 1, "expr": {"arr": "$"}}""")),
      "a spread of an operation that does not spread is Malformed SpreadUnsupported" ->
      BuiltValues.of(surface("""{"jlvm": 1, "expr": {"spread": "!", "arg": {"var": "a"}}}""")),
      "a spread given an argument list is Malformed SpreadArgumentList" ->
      BuiltValues.of(surface("""{"jlvm": 1, "expr": {"spread": "+", "arg": {"arr": []}}}""")),
      "a null var default reads as none: the canonical form drops null" ->
      BuiltValues.of(surface("""{"jlvm": 1, "expr": {"var": "a", "default": null}}""")),
      "a var default 254 arrays deep is Limit SurfaceDepth: the surface quotes it a level deeper than the canonical form" ->
      BuiltValues.of(surface("1")).wrap(surface("""["$"]"""), 254).wrap(surface("""{"jlvm": 1, "expr": {"var": "a", "default": "$"}}""")),
      // an empty array or map is a level, as the canonical JSON parser counts it: the deepest default that renders, at
      // the bound, and one level deeper
      "a var default 253 arrays deep, an empty one innermost, renders 256 deep, at the bound, and reads as itself" ->
      BuiltValues.of(surface("[]")).wrap(surface("""["$"]"""), 252).wrap(surface("""{"jlvm": 1, "expr": {"var": "a", "default": "$"}}""")),
      "a var default 254 arrays deep, an empty one innermost, is Limit SurfaceDepth: an empty array is a level" ->
      BuiltValues.of(surface("[]")).wrap(surface("""["$"]"""), 253).wrap(surface("""{"jlvm": 1, "expr": {"var": "a", "default": "$"}}""")),
      "a var default 253 maps deep, an empty one innermost, renders 256 deep, at the bound, and reads as itself" ->
      BuiltValues
        .of(surface("{}"))
        .wrap(surface("""{"k": "$"}"""), 252)
        .wrap(surface("""{"jlvm": 1, "expr": {"var": "a", "default": "$"}}""")),
      "a var default 254 maps deep, an empty one innermost, is Limit SurfaceDepth: an empty map is a level" ->
      BuiltValues
        .of(surface("{}"))
        .wrap(surface("""{"k": "$"}"""), 253)
        .wrap(surface("""{"jlvm": 1, "expr": {"var": "a", "default": "$"}}""")),
      "two var paths that do not parse are refused for the first, reading the form left to right" ->
      BuiltValues.of(surface("""{"jlvm": 1, "expr": {"arr": [{"var": "a..b"}, {"var": "$"}]}}""")),
      "a var path that does not parse before a node of no program's shape is refused for the shape: shapes come before paths" ->
      BuiltValues.of(surface("""{"jlvm": 1, "expr": {"arr": [{"var": "a..b"}, {"op": "nope", "args": []}]}}""")),
      "two map fields whose var paths do not parse are refused for the first in the form's key order, the shorter key first" ->
      BuiltValues.of(surface("""{"jlvm": 1, "expr": {"map": {"aa": {"var": "a..b"}, "z": {"var": "$"}}}}""")),
      "two map fields of no program's shape are refused for the first in the form's key order, the shorter key first" ->
      BuiltValues.of(surface("""{"jlvm": 1, "expr": {"map": {"aa": {"op": "nope", "args": []}, "z": {"nope": 1}}}}""")),
      "two map fields of shapes the form rejects are refused for the first in evaluation order, by code points" ->
      BuiltValues.of(
        surface("""{"jlvm": 1, "expr": {"map": {"aa": {"spread": "!", "arg": {"var": "a"}}, "z": {"spread": "+", "arg": {"arr": []}}}}}""")
      )
    ) ++ surfaceForms
  }

  /**
   * Forms whose literal or default has no JSON surface form (jlvm.md section 1, "Every program has a surface form"):
   * each leaf is a value no JSON text writes, held in a template by its `"$"`. `0x`-hex text, a rational with no
   * terminating decimal, and one past the JSON digit or scale bound are no program; a `0x` key and text with an
   * uppercase digit or an odd count of digits are text, and read. Of several, the first the text writes is refused;
   * and every earlier step of the order comes first.
   */
  private def surfaceForms: List[(String, BuiltValues.Built)] = {
    val hexText = CanonicalValue.text("0xab").fixture
    def ratio(n: BigInt, d: BigInt) = CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(n, d).fixture).fixture
    val third = ratio(1, 3)
    def fields(entries: (String, CanonicalValue)*) = CanonicalValue.map(entries.toList).fixture
    def litExpr(v:      CanonicalValue) = fields("lit" -> v)
    def lit(leaf:       CanonicalValue) = BuiltValues.of(leaf).wrap(surface("""{"jlvm": 1, "expr": {"lit": "$"}}"""))
    def expr(e:         CanonicalValue) = BuiltValues.of(e).wrap(surface("""{"jlvm": 1, "expr": "$"}"""))
    def arr(items:      CanonicalValue*) = fields("arr" -> CanonicalValue.array(items.toVector).fixture)
    List(
      "a literal of text in 0x-hex form is Malformed HexTextSurface: the surface would read it back as bytes" -> lit(hexText),
      "a literal of 1/3 is Malformed Render: a rational with no terminating decimal has no JSON number"       -> lit(third),
      "a literal of 1/2^10001 is Malformed Render: 10,001 decimal places are past the scale JSON reads" ->
      lit(ratio(1, BigInt(2).pow(10001))),
      "a literal of 10^9999 + 1/2 is Malformed Render: 10,001 significant digits are past the digits JSON reads" ->
      lit(ratio(BigInt(10).pow(9999) * 2 + 1, 2)),
      "0x-hex text inside a literal map's value is Malformed HexTextSurface" ->
      BuiltValues.of(hexText).wrap(surface("""{"jlvm": 1, "expr": {"lit": {"k": ["$"]}}}""")),
      "a var default of 0x-hex text is Malformed HexTextSurface: a default is checked as a literal is" ->
      BuiltValues.of(hexText).wrap(surface("""{"jlvm": 1, "expr": {"var": "a", "default": "$"}}""")),
      "a 0x-hex map key, and text with an uppercase digit or an odd count of digits, are text: the program reads as itself" ->
      BuiltValues.of(surface("""{"jlvm": 1, "expr": {"lit": {"0xab": ["0xAB", "0xabc"]}}}""")),
      "a value holding both 0x-hex text and 1/3 is refused for its rendering, which comes before the search for hex text" ->
      lit(CanonicalValue.array(Vector(hexText, third)).fixture),
      "a literal map's numbers are checked in code-point order of their keys, as the text writes them: 1/3 at aa before 1/2^10001 at b" ->
      lit(fields("b" -> ratio(1, BigInt(2).pow(10001)), "aa" -> third)),
      "of two literals with no surface form, the first the text writes is refused: 1/3 before 0x-hex text" ->
      expr(arr(litExpr(third), litExpr(hexText))),
      "of two literals with no surface form, the first the text writes is refused: 0x-hex text before 1/3" ->
      expr(arr(litExpr(hexText), litExpr(third))),
      "a map expression's fields are checked in code-point order of their keys, as the text writes them, not shorter first" ->
      expr(fields("map" -> fields("aa" -> litExpr(third), "z" -> litExpr(hexText)))),
      "a computed var's path is checked before its default" ->
      expr(fields("path" -> litExpr(hexText), "default" -> third)),
      "a spread the form rejects is refused before a literal with no surface form: shapes come first" ->
      expr(
        arr(
          litExpr(hexText),
          fields("spread" -> CanonicalValue.text("!").fixture, "arg" -> fields("var" -> CanonicalValue.text("a").fixture))
        )
      ),
      "a surface too deep is Limit SurfaceDepth before a literal with no surface form: the depth comes first" ->
      BuiltValues.of(hexText).wrap(surface("""["$"]"""), 254).wrap(surface("""{"jlvm": 1, "expr": {"var": "a", "default": "$"}}"""))
    )
  }

  /** Each decoding row: its form, and the program it reads as (its canonical CBOR) or the whole error it is refused with. */
  def decodings: List[Json] =
    decodingForms.map {
      case (name, b) =>
        val form = BuiltValues.build(b).fixtureAt(name)
        val outcome = Parser
          .fromCanonical(form)
          .fold(
            e => Json.obj("error" -> wire(e)),
            p => Json.obj("cbor" -> Parser.encode(p).map(_.toHex).fixture.asJson)
          )
        Json.obj(
          "name"    -> name.asJson,
          "form"    -> CanonicalCirce.toCirce(BuiltValues.value(b)).fixture,
          "outcome" -> outcome
        )
    }

  /** A warning as the vectors record it: `jlvm-warning`, through its generated codec. */
  def warningJson(warning: Warning): Json =
    views.JlvmWarning.codec.encode(WireProjection[Warning, views.JlvmWarning].wire(warning)).flatMap(CanonicalCirce.toCirce).fixture

  def render(jlvm: Jlvm, in: Inputs): String =
    Json
      .obj(
        "spec"     -> "docs/specs/jlvm.md".asJson,
        "version"  -> 3.asJson,
        "language" -> Program.Version.asJson,
        "schedule" -> GasSchedule.Latest.version.asJson,
        "gasLimit" -> GasLimit.Default.amount.value.asJson,
        "source"   -> in.source.asJson,
        "cases" -> in.cases.map { i =>
          val o = run(jlvm, i)
          Json.fromFields(
            List("name" -> i.name.asJson, "program" -> i.program.asJson, "data" -> i.data.asJson) ++
            i.env.map(e => "env" -> Json.fromFields(e.toList.sortBy(_._1).map { case (k, v) => k -> v.asJson })) ++
            i.built.map(b => "built" -> Json.fromFields(b.toList.sortBy(_._1))) ++
            i.gasLimit.map(l => "gasLimit" -> l.asJson) ++
            i.sweep.map(w => "sweep" -> JlvmSweep.codec.encode(w).flatMap(CanonicalCirce.toCirce).fixture) ++
            i.programCbor.map(h => "programCbor" -> h.asJson) ++
            i.dataCbor.map(h => "dataCbor" -> h.asJson) ++
            List("outcome" -> outcome(o), "gasUsed" -> o.gasUsed.value.asJson, "warnings" -> o.warnings.map(warningJson).asJson)
          )
        }.asJson,
        "aliases"   -> aliases.asJson,
        "decodings" -> decodings.asJson
      )
      .spaces2 + "\n"
}

object JlvmVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    (Jlvm.reference[IO], JlvmVectors.inputs).flatMapN { (jlvm, in) =>
      IO.blocking(Files.write(JlvmVectors.path, JlvmVectors.render(jlvm, in).getBytes(UTF_8))) >>
      IO.blocking(Files.write(JlvmVectors.parseRefusalsPath, JlvmVectors.renderParseRefusals(in).getBytes(UTF_8)))
    }
      .as(ExitCode.Success)
}

/** Where a gas case comes from, read from its name's prefix: metakit's out-of-gas cases, and dilf4s's boundary cases. */
enum GasCase(val prefix: String) {
  case MetakitOutOfGas extends GasCase("metakit gas oog: ")
  case Boundary extends GasCase("dilf4s gas boundary: ")
}

object GasCase {
  def of(name: String): Option[GasCase] = GasCase.values.find(g => name.startsWith(g.prefix))
}

object JlvmVectorsSuite extends IOSuite {

  type Res = (Jlvm, JlvmVectors.Inputs)
  def sharedResource: Resource[IO, Res] = Resource.eval((Jlvm.reference[IO], JlvmVectors.inputs).tupled)

  test("warning cases pin exact contents, order, deduplication, truncation and the cap") {
    case (jlvm, in) =>
      IO {
        val x = Vector(("x", 1L, false))
        val expected = Map(
          "warning: a plain path shadows the root"               -> x,
          "warning: explicit current avoids ambiguity"           -> Vector.empty[(String, Long, Boolean)],
          "warning: repeated ambiguity is recorded once"         -> x,
          "warning: warnings follow evaluation order"            -> Vector(("b", 1L, false), ("a", 1L, false)),
          "warning: a long Unicode path has an exact preview"    -> Vector(("😀" * 32, 160L, true)),
          "warning: distinct paths sharing a preview warn once"  -> Vector(("x" * 32, 33L, true)),
          "warning: the cap retains the first 64 distinct paths" -> Vector.tabulate(64)(i => (f"p$i%02d", 3L, false)),
          "warning: warnings survive a later type refusal"       -> x
        )
        val cases = in.cases.map(c => c.name -> c).toMap
        expected.toVector.foldMap {
          case (name, warnings) =>
            val actual = cases
              .get(name)
              .map(c =>
                JlvmVectors.run(jlvm, c).warnings.map {
                  case Warning.AmbiguousPath(p) => (p.head, p.length, p.truncated)
                }
              )
            expect.same(name -> Some(warnings), name -> actual)
        }.and(expect.same(3563, in.cases.size))
      }
  }

  test("the values the JSON surface does not show, each with its exact reason") {
    case (jlvm, in) =>
      IO {
        import JlvmVectors.SurfaceOmission._
        // a refusal's outcome has no value to show
        val omitted = in.cases.flatMap { c =>
          JlvmVectors.run(jlvm, c).result.fold(_ => None, v => JlvmVectors.surface(v).fold(o => Some(c.name -> o), _ => None))
        }
        expect
          .same(
            Map(
              "metakit JsonLogicSpec: division handles repeating decimals without exception" -> NonTerminatingRational,
              "dilf4s hex: 1 × bytes"                                                        -> HexText,
              "dilf4s +: two 700-bit rationals"                                              -> NonTerminatingRational,
              "dilf4s *: two 700-bit rationals"                                              -> NonTerminatingRational,
              "dilf4s /: two 700-bit rationals"                                              -> NonTerminatingRational,
              "dilf4s %: two 700-bit rationals"                                              -> NonTerminatingRational,
              "dilf4s min: two 700-bit rationals"                                            -> NonTerminatingRational,
              "dilf4s max: two 700-bit rationals"                                            -> NonTerminatingRational,
              "dilf4s abs: a 700-bit rational"                                               -> NonTerminatingRational
            ),
            omitted.toMap
          )
          .and(expect.same(9, omitted.size))
      }
  }

  test("committed JLVM vectors match the reference implementation") {
    case (jlvm, in) =>
      IO.blocking(new String(Files.readAllBytes(JlvmVectors.path), UTF_8)).map { committed =>
        expect(
          committed == JlvmVectors.render(jlvm, in),
          s"${JlvmVectors.path} is stale; regenerate with: tools/sbt \"jlvm/Test/runMain xyz.kd5ujc.jlvm.JlvmVectorGen\""
        )
      }
  }

  test("the production evaluator, with gnark's BN254 engine, gives every row but one: gnark's own refusal of an off-curve point") {
    case (jlvm, in) =>
      import xyz.kd5ujc.crypto.zk.ZkError
      val name = "metakit zk_opcode vector 289"
      val backend = ZkError.InvalidPoint(ZkError.PointReason.Backend(ZkError.Operation.Pairing, 4, 192L))
      Jlvm.load[IO].map { gnark =>
        // compared as rows: each evaluation allocates its own foreign causes, which no row records
        val row = (o: Outcome) => (JlvmVectors.outcome(o), o.gasUsed, o.warnings)
        val differing = in.cases.flatMap { c =>
          val (reference, production) = (JlvmVectors.run(jlvm, c), JlvmVectors.run(gnark, c))
          Option.when(row(reference) != row(production))(c.name -> (reference, production))
        }.toMap
        val expected = differing.get(name).map {
          case (reference, _) =>
            reference.copy(result = Left(JlvmError.Crypto(Op.Bn254Pairing, CryptoReason.Refused(CryptoCause.Zk(backend), Role.Pairing))))
        }
        expect
          .same(Set(name), differing.keySet)
          .and(expect.same(expected, differing.get(name).map(_._2)))
      }
  }

  test("committed program parse refusals name exactly the reference's excluded cases") {
    case (_, in) =>
      IO.blocking(new String(Files.readAllBytes(JlvmVectors.parseRefusalsPath), UTF_8)).map { committed =>
        expect.same(77L, committed.linesIterator.size.toLong).and(expect.same(JlvmVectors.renderParseRefusals(in), committed))
      }
  }

  test("each alias row: the alias parses to the program its own name writes, whose canonical form names the operation") {
    case (_, _) =>
      IO.blocking(new String(Files.readAllBytes(JlvmVectors.path), UTF_8)).flatMap(io.circe.parser.parse(_).liftTo[IO]).map { v =>
        val rows = v.hcursor.downField("aliases").as[List[Json]].fixture
        rows.foldLeft(expect.same(Ops.Aliases.size, rows.size)) { (acc, row) =>
          val c = row.hcursor
          val field = (k: String) => c.get[String](k).fixtureAt(k)
          val (alias, own) = (Parser.parse(field("program")), Parser.parse(field("own")))
          // the recorded form decodes to the program the own name writes
          val decoded = scodec.bits.ByteVector.fromHex(field("cbor")).map(Parser.decode)
          acc
            .and(expect(alias.isRight && alias == own, s"${field("alias")} parses as ${field("op")}"))
            .and(expect.same(Ops.named(field("alias")).map(_.wire), Some(field("op"))))
            .and(expect.same(Right(field("cbor")), alias.flatMap(Parser.encode).map(_.toHex)))
            .and(expect(own.isRight, "the canonical operation parses successfully"))
            .and(expect.same(Some(own), decoded))
            .and(expect.same(Right(field("id")), alias.flatMap(Parser.id[Sha256]).map(_.bytes.toHex)))
            .and(
              expect(
                !field("cbor").contains(scodec.bits.ByteVector(field("alias").getBytes(UTF_8)).toHex),
                "the form never names the alias"
              )
            )
        }
      }
  }

  private def sameObservedProduct(expected: Product, actual: Product): weaver.Expectations =
    expected.productIterator
      .zip(actual.productIterator)
      .foldLeft(
        expect
          .same(expected.getClass, actual.getClass)
          .and(expect.same(expected.productArity, actual.productArity))
          .and((expected, actual) match {
            case (left: scala.reflect.Enum, right: scala.reflect.Enum) => expect.same(left.ordinal, right.ordinal)
            case _                                                     => success
          })
      ) { case (acc, (left, right)) => acc.and(sameObservedValue(left, right)) }

  private final case class ObservedFailure(width: Long) extends RuntimeException

  // Independent evaluations allocate independent exceptions. Compare every domain field and foreign cause,
  // including diagnostic text, but not allocation identity or driver-specific stack frames.
  private def sameObservedValue(expected: Any, actual: Any): weaver.Expectations = (expected, actual) match {
    case (e: Throwable, a: Throwable) =>
      expect
        .same(e.getClass, a.getClass)
        .and(expect.same(e.getMessage, a.getMessage))
        .and(sameObservedValue(Option(e.getCause), Option(a.getCause)))
        .and(sameObservedValue(e.getSuppressed.toVector, a.getSuppressed.toVector))
        .and((e, a) match {
          case (left: Product, right: Product) => sameObservedProduct(left, right)
          case _                               => success
        })
    case (e: scodec.bits.ByteVector, a: scodec.bits.ByteVector) => expect.same(e, a)
    case (e: Product, a: Product)                               => sameObservedProduct(e, a)
    case (e: Vector[?], a: Vector[?]) =>
      e.zip(a).foldLeft(expect.same(e.size, a.size)) { case (acc, (left, right)) => acc.and(sameObservedValue(left, right)) }
    case _ => expect.same(expected, actual)
  }

  test("observed-value comparison checks exact domain payloads and foreign diagnostics") { _ =>
    IO {
      import xyz.kd5ujc.crypto.signing.CryptoError
      import CryptoError.{DecodeFailure, EncodingReason, KeyReason, Operation, Scheme, Subject}
      val expected = Left(CryptoError.BackendFailure(Operation.Verify, new IllegalArgumentException("foreign diagnostic")))
      val repeated = Left(CryptoError.BackendFailure(Operation.Verify, new IllegalArgumentException("foreign diagnostic")))
      val changedOperation = Left(CryptoError.BackendFailure(Operation.SignSchnorr, new IllegalArgumentException("foreign diagnostic")))
      val changedClass = Left(CryptoError.BackendFailure(Operation.Verify, new IllegalStateException("foreign diagnostic")))
      val changedDiagnostic = Left(CryptoError.BackendFailure(Operation.Verify, new IllegalArgumentException("different diagnostic")))
      val changedCause =
        Left(CryptoError.BackendFailure(Operation.Verify, new IllegalArgumentException("foreign diagnostic", new IllegalStateException())))
      val suppressed = new IllegalArgumentException("foreign diagnostic")
      suppressed.addSuppressed(new IllegalStateException())
      val changedSuppressed = Left(CryptoError.BackendFailure(Operation.Verify, suppressed))
      val width = CryptoError.InvalidEncoding(Subject.Bip340Message, EncodingReason.Length(32, 31))
      val otherWidth = CryptoError.InvalidEncoding(Subject.Bip340Message, EncodingReason.Length(32, 30))
      expect
        .same(true, sameObservedValue(expected, repeated).run.isValid)
        .and(expect.same(false, sameObservedValue(expected, changedOperation).run.isValid))
        .and(expect.same(false, sameObservedValue(expected, changedClass).run.isValid))
        .and(expect.same(false, sameObservedValue(expected, changedDiagnostic).run.isValid))
        .and(expect.same(false, sameObservedValue(expected, changedCause).run.isValid))
        .and(expect.same(false, sameObservedValue(expected, changedSuppressed).run.isValid))
        .and(expect.same(false, sameObservedValue(ObservedFailure(1), ObservedFailure(2)).run.isValid))
        .and(expect.same(false, sameObservedValue(width, otherWidth).run.isValid))
        .and(expect.same(false, sameObservedValue(EncodingReason.OutsideG2, EncodingReason.EmptyAggregate).run.isValid))
        .and(
          expect.same(
            false,
            sameObservedValue(
              CryptoError.InvalidKey(KeyReason.Decode(Scheme.Ristretto255, DecodeFailure.Identity)),
              CryptoError.InvalidKey(KeyReason.Decode(Scheme.Ristretto255, DecodeFailure.ZeroScalar))
            ).run.isValid
          )
        )
        .and(expect.same(false, sameObservedValue(Vector(width), Vector(width, width)).run.isValid))
        .and(
          expect
            .same(true, sameObservedValue(scodec.bits.ByteVector(1, 2), scodec.bits.ByteVector(1) ++ scodec.bits.ByteVector(2)).run.isValid)
        )
        .and(expect.same(false, sameObservedValue(scodec.bits.ByteVector(1, 2), scodec.bits.ByteVector(1, 3)).run.isValid))
    }
  }

  test("observed-value comparison checks the zk, Groth16 and VRF causes' exact payloads, ordinals and retained causes") { _ =>
    IO {
      import xyz.kd5ujc.crypto.vrf.{Vrf, VrfError}
      import xyz.kd5ujc.crypto.zk.{Groth16Error, ZkError}
      def refused(cause: CryptoCause): JlvmError = JlvmError.Crypto(Op.Bn254Pairing, CryptoReason.Refused(cause, Role.Pairing))
      def zk(e:          ZkError): JlvmError = refused(CryptoCause.Zk(e))
      def same(a:        Any, b: Any): Boolean = sameObservedValue(a, b).run.isValid
      val coordinate = zk(ZkError.Malformed(ZkError.MalformedReason.NonCanonical(ZkError.Coordinate.G1X)))
      val failed = (e: Throwable) => zk(ZkError.Malformed(ZkError.MalformedReason.BackendFailure(ZkError.Operation.Pairing, 192, e)))
      val gnark = (m: String) => failed(new IllegalStateException(m))
      val decode = (m: String) => VrfError.HashToCurveFailed(VrfError.HashToCurveReason.PointDecode(new IllegalArgumentException(m)))
      val groth16 = (r: ZkError.PointReason) =>
        refused(CryptoCause.Groth16(Groth16Error.InvalidProof(Groth16Error.InvalidReason.Curve(ZkError.InvalidPoint(r)))))
      val vrf = (s: Vrf.Suite) => refused(CryptoCause.Vrf(VrfError.Malformed(VrfError.Subject.PublicKey(s), 32, 31)))
      expect
        .same(true, same(coordinate, zk(ZkError.Malformed(ZkError.MalformedReason.NonCanonical(ZkError.Coordinate.G1X)))))
        .and(expect.same(false, same(coordinate, zk(ZkError.Malformed(ZkError.MalformedReason.NonCanonical(ZkError.Coordinate.G1Y))))))
        .and(
          expect.same(
            false,
            same(
              zk(ZkError.Malformed(ZkError.MalformedReason.Width(ZkError.Encoding.G1Point, 64, 63))),
              zk(ZkError.Malformed(ZkError.MalformedReason.Width(ZkError.Encoding.G1Point, 64, 62)))
            )
          )
        )
        .and(
          expect.same(
            false,
            same(
              zk(ZkError.InvalidPoint(ZkError.PointReason.NotInSubgroup)),
              zk(ZkError.InvalidPoint(ZkError.PointReason.Backend(ZkError.Operation.Pairing, 4, 192)))
            )
          )
        )
        .and(expect.same(true, same(gnark("native"), gnark("native"))))
        .and(expect.same(false, same(gnark("native"), gnark("other"))))
        .and(
          expect.same(
            false,
            same(gnark("native"), failed(new IllegalArgumentException("native")))
          )
        )
        .and(
          expect.same(
            false,
            same(
              gnark("native"),
              failed(new IllegalStateException("native", new IllegalStateException()))
            )
          )
        )
        .and(
          expect.same(
            false,
            same(groth16(ZkError.PointReason.NotOnCurve(ZkError.Group.G1)), groth16(ZkError.PointReason.NotOnCurve(ZkError.Group.G2)))
          )
        )
        .and(expect.same(true, same(refused(CryptoCause.Vrf(decode("bad"))), refused(CryptoCause.Vrf(decode("bad"))))))
        .and(expect.same(false, same(refused(CryptoCause.Vrf(decode("bad"))), refused(CryptoCause.Vrf(decode("worse"))))))
        .and(
          expect.same(false, same(refused(CryptoCause.Vrf(VrfError.InvalidGamma)), refused(CryptoCause.Vrf(VrfError.ChallengeMismatch))))
        )
        .and(expect.same(false, same(vrf(Vrf.Suite.Tai), vrf(Vrf.Suite.Ell2))))
        .and {
          import xyz.kd5ujc.crypto.kes.KesError
          val unexpected = (o: ZkError.Operation) => zk(ZkError.Malformed(ZkError.MalformedReason.Backend(o, 5, 128)))
          expect
            .same(true, same(unexpected(ZkError.Operation.Add), unexpected(ZkError.Operation.Add)))
            .and(expect.same(false, same(unexpected(ZkError.Operation.Add), unexpected(ZkError.Operation.Mul))))
            .and(expect.same(true, same(KesError.PeriodOutOfRange(3, 9, 16), KesError.PeriodOutOfRange(3, 9, 16))))
            .and(expect.same(false, same(KesError.PeriodOutOfRange(3, 9, 16), KesError.PeriodOutOfRange(3, 0, 16))))
        }
    }
  }

  test("every driver gives every vector case the same outcome and gas") {
    case (jlvm, in) =>
      IO {
        in.cases.foldLeft(success) { (acc, i) =>
          val reference = JlvmVectors.run(jlvm, i)
          Config.Driver.values.toList.foldLeft(acc) { (a, d) =>
            val o = JlvmVectors.run(jlvm, i, d)
            val sameResult = (reference.result, o.result) match {
              case (Left(expected), Left(actual)) => sameObservedValue(expected, actual)
              case _                              => expect.same(reference.result, o.result)
            }
            a.and(sameResult)
              .and(expect.same(reference.gasUsed, o.gasUsed))
              .and(expect.same(reference.warnings, o.warnings))
          }
        }
      }
  }

  test("metakit's out-of-gas cases: every charge is taken before the work, and running out uses the whole limit") {
    case (jlvm, in) =>
      IO {
        val gas = in.cases.filter(i => GasCase.of(i.name).isDefined)
        // dilf4s's dlog sigma_verify costs less than metakit's limit: it runs, and metakit's BN254 proof is malformed here
        val finishes = Set(
          "metakit gas oog: sigma_verify dlog at 90004",
          "dilf4s gas boundary: nested +: at its cost",
          "dilf4s gas boundary: var lookup: at its cost",
          "dilf4s gas boundary: map callback: at its cost",
          "dilf4s gas boundary: a 100-character text, its result charged last: at its cost",
          "dilf4s gas boundary: nested +, refused after the inner +'s size charge: at its cost, refused",
          "dilf4s gas boundary: var lookup of an unbound host name, refused after its charge: at its cost, refused",
          "dilf4s gas boundary: map callback, the fifth refused after its spread's element and size charges: at its cost, refused"
        )
        val read = GasSchedule.V2.varAccess.value + GasSchedule.V2.perPathSegment.value
        def named(name: String): Option[(JlvmVectors.Input, Outcome)] =
          in.cases.find(_.name == name).map(i => (i, JlvmVectors.run(jlvm, i)))
        // each metakit row's limit is metakit's offset by the row's input charges, so it runs out where metakit's did
        def inputs(i: JlvmVectors.Input): Long = InputChargesOf.text(i.program, i.data).value
        gas
          .foldLeft(expect.same(23, gas.size)) { (acc, i) =>
            val limit = i.gasLimit.getOrElse(GasLimit.Default.amount.value)
            val o = JlvmVectors.run(jlvm, i)
            val starved = o.result match {
              case Left(JlvmError.OutOfGas(required, available)) => available == limit && required > limit && o.gasUsed == Gas(limit)
              case _                                             => false
            }
            acc.and(expect(starved != finishes.contains(i.name), s"${i.name}: ${o.result}, gas ${o.gasUsed}"))
          }
          // metakit swallowed this failed charge into null for 0 gas
          .and(
            named("metakit gas oog: var lookup at 2 (metakit gave null for 0 gas)").fold(failure("the var lookup row is missing")) {
              case (i, o) =>
                val limit = inputs(i) + 2L
                expect
                  .same(Some(limit), i.gasLimit)
                  .and(expect.same(Outcome(Gas(limit), Left(JlvmError.OutOfGas(inputs(i) + read, limit))), o))
            }
          )
          // a run that succeeds pays its result's charge last, after the machine's: one short, it runs out there, at one
          // byte, 27 gas
          .and(
            expect.same(
              Option(Outcome(Gas(4778), Left(JlvmError.OutOfGas(4779, 4778)))),
              named("dilf4s gas boundary: nested +: one short").map(_._2)
            )
          )
      }
  }

  test("a run its own refusal ends pays no result charge: its last charge is the machine's, exactly at the limit") {
    case (jlvm, in) =>
      IO {
        val s = GasSchedule.V2
        val notANumber = JlvmError.Type(Op.Add, TypeReason.Expected(Vector(ValueKind.Int, ValueKind.Rational), ValueKind.Text))
        val a = CanonicalValue.text("a").fixture
        // each pair's refusal; the charge that ends its run; and what that charge asks of a limit it leaves no gas
        // under: the whole charge, or, for a spread's size charge, taken within the gas left, its first argument's part
        val pairs = List(
          ("nested +, refused after the inner +'s size charge", notANumber, s.sized(Op.Add, Vector(CanonicalValue.CInt(2), a)), None),
          (
            "var lookup of an unbound host name, refused after its charge",
            JlvmError.Malformed(MalformedReason.UnboundBinding(Preview.of("h"))),
            s.varAccess + s.perPathSegment,
            None
          ),
          (
            "map callback, the fifth refused after its spread's element and size charges",
            notANumber,
            s.sized(Op.Add, Vector(CanonicalValue.CInt(5), a)),
            Some(s.sized(Op.Add, Vector(CanonicalValue.CInt(5))))
          )
        )
        pairs.foldLeft(success) {
          case (acc, (name, refusal, last, within)) =>
            val prefix = s"${GasCase.Boundary.prefix}$name"
            in.cases.find(_.name == s"$prefix: at its cost, refused").fold(failure(s"$prefix: at its cost is missing")) { at =>
              val cost = at.gasLimit.getOrElse(0L)
              val before = cost - last.value
              def ran(limit: Long): Outcome = JlvmVectors.run(jlvm, at.copy(gasLimit = Some(limit)))
              val short = in.cases.find(_.name == s"$prefix: one short, OutOfGas")
              acc
                .and(expect.same(Outcome(Gas(cost), Left(refusal)), ran(cost)))
                .and(expect.same(Some(Some(cost - 1)), short.map(_.gasLimit)))
                .and(expect.same(Outcome(Gas(cost - 1), Left(JlvmError.OutOfGas(cost, cost - 1))), ran(cost - 1)))
                // the last charge is `last`: with `last` less the run runs out there, and one less at the charge before
                .and(expect.same(Left(JlvmError.OutOfGas(before + within.getOrElse(last).value, before)), ran(before).result))
                .and(expect.same(Left(JlvmError.OutOfGas(before, before - 1)), ran(before - 1).result))
            }
        }
      }
  }

  test("each driver gives every gas row its committed outcome, gas and warnings, under the row's limit and the published schedule") {
    case (jlvm, in) =>
      import xyz.kd5ujc.models.{jlvm_vectors => model}
      IO.blocking(new String(Files.readAllBytes(JlvmVectors.path), UTF_8)).map { text =>
        val committed = CanonicalJson.parse(text).flatMap(model.JlvmVectors.codec.decoder.decode(_)).fixtureAt(JlvmVectors.path.toString)
        val rows = committed.cases.filter(c => GasCase.of(c.name).isDefined).map(c => c.name -> c).toMap
        val gas = in.cases.filter(i => GasCase.of(i.name).isDefined)
        // an evaluation's outcome as a row records it, read back through the row's generated codec
        def recorded(o: Outcome): model.JlvmOutcome =
          CanonicalCirce.fromCirce(JlvmVectors.outcome(o)).flatMap(model.JlvmOutcome.codec.decoder.decode(_)).fixtureAt("an outcome")
        gas.foldLeft(
          expect
            .same(23, gas.size)
            .and(expect.same(gas.map(_.name).toSet, rows.keySet))
            .and(expect.same(committed.schedule: Int, Config().schedule.version))
        ) { (acc, i) =>
          rows.get(i.name).fold(acc.and(failure(s"${i.name}: no committed row"))) { row =>
            Config.Driver.values.toList.foldLeft(
              acc
                .and(expect.same(i.name -> row.gasLimit, i.name -> i.gasLimit.map(BigInt(_))))
                .and(expect(row.gasLimit.isDefined, s"${i.name}: its own limit"))
            ) { (a, d) =>
              val o = JlvmVectors.run(jlvm, i, d)
              a.and(expect.same((i.name, d, row.outcome), (i.name, d, recorded(o))))
                .and(expect.same((i.name, d, row.gasUsed), (i.name, d, BigInt(o.gasUsed.value))))
                .and(
                  expect.same((i.name, d, row.warnings), (i.name, d, o.warnings.map(WireProjection[Warning, views.JlvmWarning].wire)))
                )
            }
          }
        }
      }
  }

  test("every byte string in every vector outcome is one flat chunk (docs/specs/jlvm.md §5.5)") {
    case (jlvm, in) =>
      IO {

        /** How many byte strings `todo` holds, and how many of them are not one chunk. */
        @scala.annotation.tailrec
        def scan(todo: List[CanonicalValue], seen: Int, rough: Int): (Int, Int) = todo match {
          case Nil                               => (seen, rough)
          case CanonicalValue.CBytes(b) :: rest  => scan(rest, seen + 1, if (FlatBytes.isFlat(b)) rough else rough + 1)
          case CanonicalValue.CArray(vs) :: rest => scan(vs.toList ++ rest, seen, rough)
          case (m: CanonicalValue.CMap) :: rest  => scan(m.entries.values.toList ++ rest, seen, rough)
          case _ :: rest                         => scan(rest, seen, rough)
        }
        val scanned = in.cases.map(i => i.name -> JlvmVectors.run(jlvm, i).result.fold(_ => (0, 0), v => scan(List(v), 0, 0)))
        val rough = scanned.collect { case (name, (_, r)) if r > 0 => name }
        val seen = scanned.map(_._2._1).sum
        expect
          .same(96, seen)
          .and(expect(rough.isEmpty, s"${rough.size} outcomes hold a rope: ${rough.take(5).mkString("; ")}"))
      }
  }

  test("every canonical form that reads as a program renders exactly, at the depth bound too (jlvm.md section 1)") {
    case (_, _) =>
      IO {
        val read = JlvmVectors.decodingForms.flatMap {
          case (name, b) => Parser.fromCanonical(BuiltValues.build(b).fixtureAt(name)).toOption.map(name -> _)
        }
        val trips = read.map {
          case (name, p) =>
            val text = Parser.render(p)
            (name, text.flatMap(Parser.parse).map(_ == p), text.map(t => CanonicalJson.parse(t).isRight))
        }
        expect
          .same(
            List(
              "a program of shared parts reads as itself",
              "a null var default reads as none: the canonical form drops null",
              "a var default 253 arrays deep, an empty one innermost, renders 256 deep, at the bound, and reads as itself",
              "a var default 253 maps deep, an empty one innermost, renders 256 deep, at the bound, and reads as itself",
              "a 0x-hex map key, and text with an uppercase digit or an odd count of digits, are text: the program reads as itself"
            ),
            read.map(_._1)
          )
          .and(trips.foldMap {
            case (name, same, parses) =>
              expect(parses == Right(true), s"$name: its rendering parses, $parses")
                .and(expect(same == Right(true), s"$name: its rendering reads back as itself, $same"))
          })
      }
  }

  test("a canonical form is refused in the normative order: weight, shape, var paths, size, surface (jlvm.md section 1)") {
    case (_, _) =>
      IO {
        val kinds = JlvmVectors.decodingForms.map {
          case (name, b) => name -> Parser.fromCanonical(BuiltValues.build(b).fixtureAt(name)).map(_ => ())
        }
        val hexSurface: Either[JlvmError, Unit] = Left(JlvmError.Malformed(JlvmError.MalformedReason.HexTextSurface))
        def unrendered(what: NotJson): Either[JlvmError, Unit] =
          Left(JlvmError.Malformed(JlvmError.MalformedReason.Render(RenderError.Canonical(NotJsonRepresentable(what)))))
        def version(negative: Boolean, bits: Int): Either[JlvmError, Unit] =
          Left(
            JlvmError.Malformed(
              JlvmError.MalformedReason.Decode(
                DecodeFailure(List(PathSegment.Key(Preview.of("jlvm"))), DecodeReason.IntegerLiteral(1, negative, bits))
              )
            )
          )
        expect.same(
          List(
            Left(JlvmError.Limit(JlvmError.LimitReason.CanonicalWeight(Parser.MaxCanonicalWeight))),
            Left(JlvmError.Limit(JlvmError.LimitReason.CanonicalWeight(Parser.MaxCanonicalWeight))),
            // a version of 2, 0, -1 and -2^64: each by its sign and magnitude's bit length (conformance.md section 8)
            version(negative = false, bits = 2),
            version(negative = false, bits = 0),
            version(negative = true, bits = 1),
            version(negative = true, bits = 65),
            Left(JlvmError.Malformed(JlvmError.MalformedReason.VarPath(JlvmError.PathRefusal.EmptyPathSegment(Preview.of("a..b"))))),
            Left(JlvmError.Limit(JlvmError.LimitReason.ProgramSize(Program.MaxSize))),
            Right(()),
            Left(JlvmError.Malformed(JlvmError.MalformedReason.SpreadUnsupported(Op.Not))),
            Left(JlvmError.Malformed(JlvmError.MalformedReason.SpreadArgumentList(Op.Add))),
            Right(()),
            // 254 arrays, the default's quoting array and the var's map: the surface is 257 deep
            Left(JlvmError.Limit(JlvmError.LimitReason.SurfaceDepth(257, Program.MaxSurfaceDepth))),
            // 253 arrays or maps, the innermost empty, render 256 deep; 254 of them 257
            Right(()),
            Left(JlvmError.Limit(JlvmError.LimitReason.SurfaceDepth(257, Program.MaxSurfaceDepth))),
            Right(()),
            Left(JlvmError.Limit(JlvmError.LimitReason.SurfaceDepth(257, Program.MaxSurfaceDepth))),
            Left(JlvmError.Malformed(JlvmError.MalformedReason.VarPath(JlvmError.PathRefusal.EmptyPathSegment(Preview.of("a..b"))))),
            Left(
              JlvmError.Malformed(
                JlvmError.MalformedReason.Decode(
                  DecodeFailure(
                    List("expr", "arr")
                      .map(k => PathSegment.Key(Preview.of(k))) ++ List(PathSegment.Index(1), PathSegment.Key(Preview.of("op"))),
                    DecodeReason.UnknownTextAlternative(Preview.of("nope"))
                  )
                )
              )
            ),
            // of a map's entries, the shorter key first ("z" before "aa"): the form's encoded order, for paths and shapes
            Left(JlvmError.Malformed(JlvmError.MalformedReason.VarPath(JlvmError.PathRefusal.EmptyBindingName(Preview.of("$"))))),
            Left(
              JlvmError.Malformed(
                JlvmError.MalformedReason.Decode(
                  DecodeFailure(List("expr", "map", "z").map(k => PathSegment.Key(Preview.of(k))), DecodeReason.NoMapAlternative(1))
                )
              )
            ),
            // and the spreads it rejects in evaluation order, by code points ("aa" before "z")
            Left(JlvmError.Malformed(JlvmError.MalformedReason.SpreadUnsupported(Op.Not))),
            // no surface form (jlvm.md section 1): hex text, then core's refusals of the rationals' renderings
            hexSurface,
            unrendered(NotJson.NonTerminatingRational),
            unrendered(NotJson.OverLongNumber),
            unrendered(NotJson.OverLongNumber),
            hexSurface,
            hexSurface,
            Right(()),
            // both in one value: its numbers before its text is searched for hex
            unrendered(NotJson.NonTerminatingRational),
            // a literal map's numbers by code points ("aa" before "b"), not in its encoded order
            unrendered(NotJson.NonTerminatingRational),
            // the first in the text's order: array items, then map fields by code points ("aa" before "z"), a path before its default
            unrendered(NotJson.NonTerminatingRational),
            hexSurface,
            unrendered(NotJson.NonTerminatingRational),
            hexSurface,
            // the earlier steps first: a rejected shape, the surface's depth
            Left(JlvmError.Malformed(JlvmError.MalformedReason.SpreadUnsupported(Op.Not))),
            Left(JlvmError.Limit(JlvmError.LimitReason.SurfaceDepth(257, Program.MaxSurfaceDepth)))
          ),
          kinds.map(_._2)
        )
      }
  }

  test("an overweight form built with shared parts is refused from its weight, without being expanded") {
    case (_, _) =>
      IO {
        // [x, x] nested 60 deep: 2^60 leaves in 60 arrays, which no decoder could walk; inside a valid envelope
        val deep = BuiltValues.of(CanonicalValue.CNull).wrap(JlvmVectors.surfaceOf("""["$", "$"]"""), 60)
        val form = BuiltValues.build(deep.wrap(JlvmVectors.surfaceOf("""{"jlvm": 1, "expr": {"arr": "$"}}""")))
        expect(form.map(_.weight > Parser.MaxCanonicalWeight) == Right(true), "the form is overweight")
          .and(expect(form.map(Parser.fromCanonical).exists(_.left.exists(e => e.kind == JlvmErrorKind.Limit)), "and Limit at once"))
      }
  }

  test("case names are unique") {
    case (_, in) =>
      IO {
        expect.same(in.cases.size, in.cases.map(_.name).distinct.size)
      }
  }
}
