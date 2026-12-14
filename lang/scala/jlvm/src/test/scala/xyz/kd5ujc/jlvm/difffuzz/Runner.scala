package xyz.kd5ujc.jlvm.difffuzz

import java.io.{BufferedReader, InputStreamReader, OutputStream}
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.effect.{ExitCode, IO, IOApp, Resource}
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.{BuiltValues, CanonicalValue, Cbor}
import xyz.kd5ujc.core.circe.CanonicalCirce
import xyz.kd5ujc.jlvm._
import xyz.kd5ujc.models.{codec_errors => codecViews, jlvm_errors => views}

/**
 * The reference's side of the differential harness: one case to one [[Record]], as `JlvmVectors.run` evaluates a
 * vector case. Each binding is parsed in order; the first that fails is the outcome, with no gas. The bindings built
 * with shared parts are added, and the program as given (its text, or its form's CBOR) and the data's text are
 * evaluated with the case's gas limit and the latest schedule, so the evaluation reads and charges them (jlvm.md
 * section 7). The driver calls this in process; [[Runner]] is the same function as a program, for a batch in a file.
 */
object Evaluate {

  enum Error {
    case ResultEncoding(cause: Cbor.TooLarge)
    case Binding(name: String, cause: BuiltValues.ReadError)

    /** A parsed program's canonical encoding refused for a reason other than a bound: a broken parser. */
    case ProgramEncoding(cause: JlvmError)
  }

  /**
   * A parsed program's wire identity: its canonical CBOR, or none for one past an encoding bound (depth or size), which
   * still runs. Any other refusal is an error.
   */
  private def identity(program: Program): Either[Error, Option[String]] =
    Parser.encode(program) match {
      case Right(b)                 => Right(Some(b.toHex))
      case Left(JlvmError.Limit(_)) => Right(None)
      case Left(other)              => Left(Error.ProgramEncoding(other))
    }

  private def error(e: JlvmError): Record.Outcome =
    Record.Outcome.Error(JlvmVectors.view(e))

  private def value(v: CanonicalValue): Either[Error, Record.Outcome] =
    Cbor.encode(v).bimap(Error.ResultEncoding(_), Record.Outcome.Value(_))

  /** A recipe that does not build is a broken case file, never an outcome: `Left`, as a runner fault. */
  private def built(name: String, recipe: io.circe.Json): Either[Error, (String, CanonicalValue)] =
    CanonicalCirce
      .fromCirce(recipe)
      .leftMap(BuiltValues.ReadError.Canonical(_))
      .flatMap(BuiltValues.built)
      .bimap(Error.Binding(name, _), name -> _)

  /** A refusal of one of a case's inputs, and the JSON text it read, if it read one (a form is bytes). */
  private final case class Refusal(error: JlvmError, text: Option[String])

  /** The case's program: its surface parsed, or its form decoded. */
  private def program(c: FuzzCase): Either[Refusal, Program] =
    c.source match {
      case FuzzCase.Source.Surface(text) => Parser.parse(text).leftMap(Refusal(_, Some(text)))
      case FuzzCase.Source.Form(bytes)   => Parser.decode(bytes).leftMap(Refusal(_, None))
    }

  /** The case's data as an evaluation is given it: its text, or its canonical encoding. */
  private def dataInput(c: FuzzCase): Input = c.dataCbor.fold[Input](Input.Text(c.data))(Input.Cbor(_))

  /** The case's program as an evaluation is given it: its text, or its form's CBOR. */
  private def programInput(c: FuzzCase): Input =
    c.source match {
      case FuzzCase.Source.Surface(text) => Input.Text(text)
      case FuzzCase.Source.Form(bytes)   => Input.Cbor(bytes)
    }

  private def json(text: String): Either[Refusal, CanonicalValue] = JsonSurface.parse(text).leftMap(Refusal(_, Some(text)))

  /** The case's bindings, read in order: the first that does not parse is the refusal, and nothing after it is read. */
  private def bindings(c: FuzzCase): Either[Refusal, Vector[(String, CanonicalValue)]] =
    c.env.traverse { case (k, v) => json(v).map(k -> _) }

  /**
   * The reference's record `r` of `c` as a runner counting JSON text positions in `units` gives it (conformance.md
   * section 3: UTF-16 code units in Scala and TypeScript, UTF-8 bytes in Rust): a `JsonSyntax` or `InvalidNumber`
   * offset into the text a refused input read is counted again in `units`. They differ only past text that is not ASCII.
   * The record's outcome is looked at first; only a refusal holding a position has its case's inputs read again, in
   * the order and with the reader that refused one, to find that input's text. A record holds exactly the fields every
   * runner reports, so it does not carry the text.
   */
  def measured(c: FuzzCase, units: TextUnits, r: Record): Record =
    (units, r.outcome) match {
      case (TextUnits.Utf16, _) => r
      case (TextUnits.Utf8, Record.Outcome.Error(views.JlvmError.Malformed(reason))) =>
        read(reason).flatMap { case (cause, as) => positioned(cause).map { case (offset, at) => (offset, at.andThen(as)) } }.flatMap {
          case (offset, at) => refusedText(c).map(text => at(utf8Offset(text, offset)))
        }
          .fold(r)(e => r.copy(outcome = Record.Outcome.Error(views.JlvmError.Malformed(e))))
      case (TextUnits.Utf8, _) => r
    }

  /**
   * A reader's refusal of JSON text an evaluation was given, and the reason holding it: a program's or a binding's
   * (`Canonical`), or the data's (`Data`). No other reason holds a position in a text the case gave.
   */
  private def read(
    reason: views.JlvmMalformedReason
  ): Option[(codecViews.CanonicalError, codecViews.CanonicalError => views.JlvmMalformedReason)] = {
    import views.JlvmMalformedReason._
    reason match {
      case Canonical(cause) => Some(cause -> (Canonical(_)))
      case Data(cause)      => Some(cause -> (Data(_)))
      case _: Render | _: Decode | NotJson | HexTextSurface | MissingSubexpression | ObjectShape | VarPathShape | VarArguments |
          UnquotedDefault | _: VarPath | _: UnspellablePath | NullDefault | _: SpreadUnsupported | _: SpreadArgumentList | _: SpreadKind |
          _: BindingShadow | _: ObjectKey | _: FormArguments | _: BindingName | BindingShape | BindingsShape | DuplicateBinding |
          _: UnboundBinding | _: UnsupportedOperation | _: IndexFault | _: ArrayCall | _: RemovedOperation | _: UnknownOperation =>
        None
    }
  }

  /**
   * The JSON text of the input `c` refuses, read in the order [[record]] reads its inputs: its bindings, then its
   * program, then its data.
   */
  private def refusedText(c: FuzzCase): Option[String] =
    bindings(c).flatMap(_ => program(c)).flatMap(_ => c.dataCbor.fold(json(c.data).void)(_ => Right(()))).swap.toOption.flatMap(_.text)

  /** A refusal's position in JSON text, if it holds one, and the refusal with that position replaced. */
  private def positioned(e: codecViews.CanonicalError): Option[(Long, Long => codecViews.CanonicalError)] = {
    import codecViews.CanonicalError._
    e match {
      case JsonSyntax(offset, reason)                 => Some(offset -> (JsonSyntax(_, reason)))
      case InvalidNumber(length, Some(offset), bound) => Some(offset -> (o => InvalidNumber(length, Some(o), bound)))
      case InvalidNumber(_, None, _) | UnpairedSurrogate | DuplicateKey(_) | RationalTooWide(_) | IntegerTooWide(_) | NotJsonRepresentable(
            _
          ) | TypeMismatch(_) | UnexpectedEnd(_) | TrailingBytes(_) | DepthExceeded(_) | NonCanonical(_, _) | Unsupported(_, _) |
          InvalidUtf8(_) =>
        None
    }
  }

  /** The UTF-8 bytes of `text`'s first `units` UTF-16 code units: a surrogate pair is four, a lone surrogate three. */
  private def utf8Offset(text: String, units: Long): Long = {
    val prefix = text.substring(0, units.min(text.length.toLong).toInt)
    prefix.codePoints().toArray.foldLeft(0L)((n, cp) => n + (if (cp < 0x80) 1 else if (cp < 0x800) 2 else if (cp < 0x10000) 3 else 4))
  }

  /** A case's limit: its own, or the default. */
  private def limitOf(c: FuzzCase): GasLimit = c.gasLimit.fold(GasLimit.Default)(l => GasLimit(Gas(l)))

  /** The record of `c`: its program's identity, if the program reads, whatever the outcome. */
  def record(jlvm: Jlvm, c: FuzzCase): Either[Error, Record] =
    program(c).toOption.flatTraverse(identity).flatMap { form =>
      bindings(c).fold(
        r => Right(Record(c.name, form, error(r.error), 0L, Vector.empty)),
        env =>
          c.built.traverse { case (k, b) => built(k, b) }.flatMap { heavy =>
            val o = jlvm.evaluate(programInput(c), dataInput(c), (env ++ heavy).toMap, Config(limit = limitOf(c)))
            o.result
              .fold(e => Right(error(e)), value)
              .map(Record(c.name, form, _, o.gasUsed.value, o.warnings.map { case Warning.AmbiguousPath(p) => p.head -> p.length }))
          }
      )
    }

  /** The reference's message for a case's error, if it fails: informative, for inspecting a run (`--dump`). */
  def message(jlvm: Jlvm, c: FuzzCase): Option[String] =
    bindings(c).fold(
      r => Some(r.error.message),
      env => jlvm.evaluate(programInput(c), dataInput(c), env.toMap, Config(limit = limitOf(c))).result.left.toOption.map(_.message)
    )

  /**
   * Whether the reference's record `r` of `c` keeps its own metering rules (jlvm.md section 7), judged from the case
   * alone, so it applies to a shrunk case as to the one generated: out of gas, the gas used and `available` are the
   * limit; otherwise the gas used is within it; and below the default limit, the default gives the same record, or
   * runs past the limit if this one ran out. A limit at the exact cost or one below it is where these are sharpest.
   */
  def metered(reference: FuzzCase => Either[Fault, Record], c: FuzzCase, r: Record): Either[Fault, Boolean] = {
    val default = GasLimit.Default.amount.value
    val limit = c.gasLimit.getOrElse(default)
    val available = Record.available(r.outcome)
    val starved = available.isDefined
    lazy val free = reference(c.copy(gasLimit = None))
    val local = if (starved) r.gasUsed == limit && available.contains(limit) else r.gasUsed <= limit
    if (!local || limit >= default) Right(local)
    else free.map(f => if (starved) f.gasUsed > limit else f.copy(name = r.name) == r)
  }

  /** One transport line to one record line; a line that cannot be read or run is a runner fault, `Left`. */
  def line(jlvm: Jlvm, l: String): Either[Fault, String] =
    FuzzCase.fromTransport(l).leftMap(Fault.Wire(_)).flatMap(record(jlvm, _).leftMap(Fault.Evaluation(_))).map(r => Record.json(r).noSpaces)
}

/**
 * `tools/sbt "jlvm/Test/runMain xyz.kd5ujc.jlvm.difffuzz.Runner [cases.jsonl]"`: reads transport lines (from the file, or
 * standard input), writes one record line per case to standard output as UTF-8, flushed per record, so a driver can
 * stream to it. A line it cannot read or run ends the run with a non-zero exit.
 */
object Runner extends IOApp {

  private def lines(args: List[String]): Resource[IO, BufferedReader] =
    args.headOption.fold(Resource.eval(IO(new BufferedReader(new InputStreamReader(System.in, UTF_8))))) { f =>
      Resource.fromAutoCloseable(IO.blocking(Files.newBufferedReader(Paths.get(f), UTF_8)))
    }

  private def put(out: OutputStream, s: String): IO[Unit] =
    IO.blocking {
      out.write((s + "\n").getBytes(UTF_8))
      out.flush()
    }

  def run(args: List[String]): IO[ExitCode] =
    (Resource.eval(Jlvm.reference[IO]), lines(args)).tupled.use {
      case (jlvm, in) =>
        val out: OutputStream = System.out
        def loop: IO[ExitCode] =
          IO.blocking(Option(in.readLine())).flatMap {
            case None                 => IO.pure(ExitCode.Success)
            case Some(l) if l.isEmpty => loop
            case Some(l) =>
              Evaluate.line(jlvm, l).fold(e => IO.blocking(System.err.println(s"runner: $e")).as(ExitCode.Error), put(out, _) >> loop)
          }
        loop
    }
}
