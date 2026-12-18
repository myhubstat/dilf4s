package xyz.kd5ujc.crypto.vrf

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.syntax.all._

import xyz.kd5ujc.core.canonical.Preview
import xyz.kd5ujc.core.hash.{Hasher, Sha256}
import xyz.kd5ujc.crypto.FixtureHex
import xyz.kd5ujc.crypto.curve25519.Point
import xyz.kd5ujc.crypto.vrf.VrfError.Subject
import xyz.kd5ujc.models.crypto_errors.VrfErrorKind

import cafe.cryptography.curve25519.Scalar
import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/** Replays the libsodium (Cardano) oracle corpus against [[Vrf.draft03]]; see the corpus README for provenance. */
object Draft03CorpusSuite extends SimpleIOSuite {

  /** The corpus files this suite reads, by their names in the corpus directory. */
  enum CorpusFile(val name: String) {
    case Vectors extends CorpusFile("vectors.tsv")
    case Expected extends CorpusFile("expected.tsv")
    case Additional extends CorpusFile("additional.tsv")
    case AdditionalResults extends CorpusFile("additional-results.tsv")
    case Helpers extends CorpusFile("helpers.tsv")
    case HelperResults extends CorpusFile("helper-results.tsv")
  }

  /**
   * Why the corpus is not what this suite was written for, by file and 0-based line: a line with the wrong number of
   * columns, a cell that is not hex (by its 0-based column), a verdict or helper step it does not know, a step with the
   * wrong number of inputs, an input or result at the wrong width, a helper result file without a line per helper row,
   * or a checksum manifest that does not list exactly the corpus files.
   */
  enum CorpusFault {
    case Columns(file: CorpusFile, line: Int, expected: Int, actual: Int)
    case Hex(file: CorpusFile, line: Int, column: Int)
    case UnknownVerdict(file: CorpusFile, line: Int, verdict: Preview)
    case NoStep(file: CorpusFile, line: Int, columns: Int)
    case UnknownStep(file: CorpusFile, line: Int, tag: Preview)
    case StepInputs(file: CorpusFile, line: Int, step: Step, expected: Int, actual: Int)
    case StepWidth(file: CorpusFile, line: Int, column: Int, expected: Long, actual: Long)
    case ResultWidth(file: CorpusFile, line: Int, column: Int, expected: Long, actual: Long)
    case ResultCount(file: CorpusFile, expected: Int, actual: Int)
    case ManifestLine(line: Int)
    case ManifestHex(line: Int)
    case ManifestWidth(line: Int, expected: Long, actual: Long)
    case UnknownFile(line: Int, name: Preview)
    case ManifestFiles(listed: Vector[CorpusFile])
  }

  final case class CorpusViolation(fault: CorpusFault) extends RuntimeException {
    override def getMessage: String = fault.toString
  }

  /** A verification row's input: bytes, or the oracle's null pointer. */
  enum Cell {
    case Bytes(value: ByteVector)
    case Null
  }

  final case class Row(id: String, publicKey: Cell, proof: Cell, alpha: Cell)

  /** The oracle's verdict on a row, as its result files write it (`VALID:<beta>`, `INVALID`, `MALFORMED`). */
  enum Verdict {
    case Valid(beta: ByteVector)
    case Invalid, Malformed
  }

  /**
   * The oracle helper's intermediate steps, by the tag its rows carry, with their inputs' widths and their result's: a
   * point's encoding (32 bytes), or a transcript's `h || U || V || c || beta` (3 * 32 + 16 + 64 = 176).
   */
  enum Step(val tag: String, val widths: Vector[Option[Long]], val resultWidth: Long) {
    case Decode extends Step("d", Vector(Some(32L)), 32L)
    case Uniform extends Step("u", Vector(Some(32L)), 32L)
    case Equation extends Step("e", Vector(Some(32L), Some(32L), Some(16L), Some(32L)), 32L)
    case Transcript extends Step("t", Vector(Some(32L), Some(80L), None), 176L)

    /** How many inputs the step takes. */
    def inputs: Int = widths.size
  }

  /** A helper step's inputs, by step. */
  enum StepInput {
    case Decode(in: ByteVector)
    case Uniform(in: ByteVector)
    case Equation(p: ByteVector, q: ByteVector, c: ByteVector, s: ByteVector)
    case Transcript(pk: ByteVector, pi: ByteVector, alpha: ByteVector)

    def step: Step = this match {
      case Decode(_)            => Step.Decode
      case Uniform(_)           => Step.Uniform
      case Equation(_, _, _, _) => Step.Equation
      case Transcript(_, _, _)  => Step.Transcript
    }
  }

  final case class HelperRow(id: String, input: StepInput) {
    def step: Step = input.step
  }

  /** A helper's result: a decoded point (small order or not), bytes, or `INVALID`. */
  enum StepResult {
    case Small(point: ByteVector)
    case PointOf(point: ByteVector)
    case Bytes(value: ByteVector)
    case Invalid
  }

  private val dir = Paths.get("docs", "test-vectors", "vrf", "draft03-corpus")
  private def raw(name:  String): Array[Byte] = Files.readAllBytes(dir.resolve(name))
  private def cols(line: String): Vector[String] = line.split("\t", -1).toVector
  private def text(name: String): Vector[String] = new String(raw(name), UTF_8).linesIterator.toVector

  /** Each line of a corpus file parsed, or the first line's fault. */
  private def parse[A](lines: Vector[String])(line: (Vector[String], Int) => Either[CorpusFault, A]): Either[CorpusFault, Vector[A]] =
    lines.zipWithIndex.traverse { case (l, i) => line(cols(l), i) }

  private def read[A](file: CorpusFile)(parser: (CorpusFile, Vector[String]) => Either[CorpusFault, Vector[A]]): Vector[A] =
    parser(file, text(file.name)).leftMap(CorpusViolation(_)).toTry.get

  private def hex(file: CorpusFile, line: Int, column: Int)(cell: String): Either[CorpusFault, ByteVector] =
    FixtureHex.digits(cell).toRight(CorpusFault.Hex(file, line, column))

  /** A result the oracle writes at a fixed width: a VRF output (64 bytes) or a point's encoding (32). */
  private def sized(file: CorpusFile, line: Int, column: Int, width: Long)(cell: String): Either[CorpusFault, ByteVector] =
    hex(file, line, column)(cell).flatMap(b => Either.cond(b.size == width, b, CorpusFault.ResultWidth(file, line, column, width, b.size)))

  /** Verification rows: `id, pk, proof, alpha`, each cell hex or the oracle's `NULL`. */
  def parseRows(file: CorpusFile, lines: Vector[String]): Either[CorpusFault, Vector[Row]] = parse(lines) {
    case (Vector(id, pk, proof, alpha), i) =>
      def cell(column: Int, c: String) = if (c == "NULL") Right(Cell.Null) else hex(file, i, column)(c).map(Cell.Bytes(_))
      (cell(1, pk), cell(2, proof), cell(3, alpha)).mapN(Row(id, _, _, _))
    case (other, i) => Left(CorpusFault.Columns(file, i, 4, other.size))
  }

  /** The oracle's verdicts: `id, VALID:<beta> | INVALID | MALFORMED`. */
  def parseVerdicts(file: CorpusFile, lines: Vector[String]): Either[CorpusFault, Vector[(String, Verdict)]] = parse(lines) {
    case (Vector(id, "INVALID"), _)   => Right(id -> Verdict.Invalid)
    case (Vector(id, "MALFORMED"), _) => Right(id -> Verdict.Malformed)
    case (Vector(id, valid), i) if valid.startsWith("VALID:") =>
      sized(file, i, 1, 64L)(valid.stripPrefix("VALID:")).map(b => id -> Verdict.Valid(b))
    case (Vector(_, other), i) => Left(CorpusFault.UnknownVerdict(file, i, Preview.of(other)))
    case (other, i)            => Left(CorpusFault.Columns(file, i, 2, other.size))
  }

  /** Helper rows: `id, tag, inputs...`, the inputs the tag's step takes. */
  def parseHelpers(file: CorpusFile, lines: Vector[String]): Either[CorpusFault, Vector[HelperRow]] = parse(lines) {
    case (id +: tag +: inputs, i) =>
      for {
        step <- Step.values.find(_.tag == tag).toRight(CorpusFault.UnknownStep(file, i, Preview.of(tag)))
        in   <- inputs.zipWithIndex.traverse { case (c, k) => hex(file, i, k + 2)(c) }
        arity = CorpusFault.StepInputs(file, i, step, step.inputs, in.size)
        input <- step match {
          case Step.Decode     => in match { case Vector(a) => Right(StepInput.Decode(a)); case _ => Left(arity) }
          case Step.Uniform    => in match { case Vector(a) => Right(StepInput.Uniform(a)); case _ => Left(arity) }
          case Step.Equation   => in match { case Vector(a, b, c, d) => Right(StepInput.Equation(a, b, c, d)); case _ => Left(arity) }
          case Step.Transcript => in match { case Vector(a, b, c) => Right(StepInput.Transcript(a, b, c)); case _ => Left(arity) }
        }
        // each input the step reads at a fixed width (a transcript's message is any length)
        _ <- step.widths.zip(in).zipWithIndex.traverse_ {
          case ((Some(w), b), k) => Either.cond(b.size == w, (), CorpusFault.StepWidth(file, i, k + 2, w, b.size))
          case ((None, _), _)    => Right(())
        }
      } yield HelperRow(id, input)
    case (other, i) => Left(CorpusFault.NoStep(file, i, other.size))
  }

  /**
   * Helper results, a line for each helper row, whose steps are `steps`: `id, INVALID | SMALL:<point> | POINT:<point> |
   * <bytes>`, the untagged bytes at the paired step's result width.
   */
  def parseResults(file: CorpusFile, steps: Vector[Step], lines: Vector[String]): Either[CorpusFault, Vector[(String, StepResult)]] =
    Either.cond(lines.size == steps.size, lines.zip(steps), CorpusFault.ResultCount(file, steps.size, lines.size)).flatMap {
      _.zipWithIndex.traverse {
        case ((l, step), i) =>
          cols(l) match {
            case Vector(id, "INVALID") => Right(id -> StepResult.Invalid)
            case Vector(id, result) =>
              val point = sized(file, i, 1, 32L)
              (if (result.startsWith("SMALL:")) point(result.stripPrefix("SMALL:")).map(StepResult.Small(_))
               else if (result.startsWith("POINT:")) point(result.stripPrefix("POINT:")).map(StepResult.PointOf(_))
               else sized(file, i, 1, step.resultWidth)(result).map(StepResult.Bytes(_))).map(id -> _)
            case other => Left(CorpusFault.Columns(file, i, 2, other.size))
          }
      }
    }

  /** `SHA256SUMS`: `<sha-256>  <name>` for exactly the corpus files, each once; nothing is read before this holds. */
  def parseManifest(lines: Vector[String]): Either[CorpusFault, Vector[(ByteVector, CorpusFile)]] =
    lines.zipWithIndex.traverse {
      case (l, i) =>
        l.split("  ", -1).toVector match {
          case Vector(sum, name) =>
            (
              FixtureHex
                .digits(sum)
                .toRight(CorpusFault.ManifestHex(i))
                .flatMap(d => Either.cond(d.size == 32L, d, CorpusFault.ManifestWidth(i, 32L, d.size))),
              CorpusFile.values.find(_.name == name).toRight(CorpusFault.UnknownFile(i, Preview.of(name)))
            ).tupled
          case _ => Left(CorpusFault.ManifestLine(i))
        }
    }.flatMap { listed =>
      val files = listed.map(_._2)
      Either.cond(files.sortBy(_.ordinal) == CorpusFile.values.toVector, listed, CorpusFault.ManifestFiles(files))
    }

  private def rows(file: CorpusFile): Vector[Row] = read(file)(parseRows)

  private def verdicts(file: CorpusFile): Vector[(String, Verdict)] = read(file)(parseVerdicts)

  /** `NULL` cells are the oracle's null-pointer envelopes; a typed API cannot receive null, so they are malformed. */
  /** The verifier's whole result on a row, or none for a row it is never called on (a `NULL` among its cells). */
  private def verified(row: Row): Option[Either[VrfError, VrfOutput[EcVrfDraft03]]] = (row.publicKey, row.proof, row.alpha) match {
    case (Cell.Bytes(pk), Cell.Bytes(proof), Cell.Bytes(alpha))    => Some(Vrf.draft03.verifyBytes(pk, alpha, proof))
    case (Cell.Null, _, _) | (_, Cell.Null, _) | (_, _, Cell.Null) => None
  }

  private def outcome(row: Row): Verdict = verified(row).fold(Verdict.Malformed) {
    case Right(beta)                       => Verdict.Valid(beta.bytes)
    case Left(VrfError.Malformed(_, _, _)) => Verdict.Malformed
    case Left(
          VrfError.InvalidPublicKey | VrfError.SmallOrderPublicKey | VrfError.InvalidGamma | VrfError.NonCanonicalScalar |
          VrfError.ChallengeMismatch | VrfError.KeyMismatch | VrfError.HashToCurveFailed(_) | VrfError.ZeroNonce
        ) =>
      Verdict.Invalid
  }

  test("corpus files match their recorded SHA-256 sums, and the manifest lists exactly the corpus files") {
    cats.effect.IO(text("SHA256SUMS")).map(parseManifest).flatMap(_.leftMap(CorpusViolation(_)).liftTo[cats.effect.IO]).map { sums =>
      sums.foldLeft(expect.same(6, sums.size)) {
        case (acc, (sum, file)) => acc.and(expect.same(sum, Hasher[Sha256].digest(ByteVector.view(raw(file.name))).bytes))
      }
    }
  }

  pureTest("an unreadable corpus line or manifest is refused with its exact fault") {
    import CorpusFault._
    val all = CorpusFile.values.toVector
    val manifest = all.map(f => s"${"00" * 32}  ${f.name}")
    val parsed = Vector(
      parseRows(CorpusFile.Vectors, Vector("a\t00\t00")),
      parseRows(CorpusFile.Vectors, Vector("ok\t00\tNULL\t", "x\t00\tzz\t00")),
      parseVerdicts(CorpusFile.Expected, Vector("x")),
      parseVerdicts(CorpusFile.Expected, Vector("x\tMAYBE")),
      parseVerdicts(CorpusFile.Expected, Vector("x\tVALID:zz")),
      parseHelpers(CorpusFile.Helpers, Vector("x")),
      parseHelpers(CorpusFile.Helpers, Vector("x\tq\t00")),
      parseHelpers(CorpusFile.Helpers, Vector("x\td\t00\t00")),
      parseHelpers(CorpusFile.Helpers, Vector(s"x\te\t${"00" * 32}\t${"00" * 32}\t${"00" * 16}\t${"00" * 31}")),
      parseHelpers(CorpusFile.Helpers, Vector(s"x\tt\t${"00" * 32}\t${"00" * 79}\t")),
      // a lone digit or upper case is not corpus hex, though scodec would read them
      parseRows(CorpusFile.Vectors, Vector("x\t0\t00\t00")),
      parseHelpers(CorpusFile.Helpers, Vector("x\te\t00\tzz\t00\t00")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Decode), Vector("x\ta\tb")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Decode), Vector("x\tSMALL:zz")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Uniform), Vector("x\tAB")),
      // a VRF output is 64 bytes, a point's encoding 32 and a transcript 176
      parseVerdicts(CorpusFile.Expected, Vector("x\tVALID:00")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Decode), Vector("x\tSMALL:01")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Decode), Vector(s"x\tPOINT:${"00" * 33}")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Uniform), Vector("x\t01")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Decode, Step.Equation), Vector("x\tINVALID", s"y\t${"00" * 33}")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Transcript), Vector(s"x\t${"00" * 32}")),
      // a result line for each helper row
      parseResults(CorpusFile.HelperResults, Vector(Step.Decode), Vector("x\tINVALID", "y\tINVALID")),
      parseResults(CorpusFile.HelperResults, Vector(Step.Decode, Step.Uniform), Vector("x\tINVALID")),
      parseManifest(Vector("no separator")),
      parseManifest(Vector(s"zz  ${CorpusFile.Vectors.name}")),
      parseManifest(Vector(s"00  ${CorpusFile.Vectors.name}")),
      parseManifest(Vector(s"${"00" * 32}  README.md")),
      parseManifest(manifest.drop(1)),
      parseManifest(manifest :+ manifest.head)
    )
    val faults: Vector[CorpusFault] = Vector(
      Columns(CorpusFile.Vectors, 0, 4, 3),
      Hex(CorpusFile.Vectors, 1, 2),
      Columns(CorpusFile.Expected, 0, 2, 1),
      UnknownVerdict(CorpusFile.Expected, 0, Preview.of("MAYBE")),
      Hex(CorpusFile.Expected, 0, 1),
      NoStep(CorpusFile.Helpers, 0, 1),
      UnknownStep(CorpusFile.Helpers, 0, Preview.of("q")),
      StepInputs(CorpusFile.Helpers, 0, Step.Decode, 1, 2),
      StepWidth(CorpusFile.Helpers, 0, 5, 32, 31),
      StepWidth(CorpusFile.Helpers, 0, 3, 80, 79),
      Hex(CorpusFile.Vectors, 0, 1),
      Hex(CorpusFile.Helpers, 0, 3),
      Columns(CorpusFile.HelperResults, 0, 2, 3),
      Hex(CorpusFile.HelperResults, 0, 1),
      Hex(CorpusFile.HelperResults, 0, 1),
      ResultWidth(CorpusFile.Expected, 0, 1, 64, 1),
      ResultWidth(CorpusFile.HelperResults, 0, 1, 32, 1),
      ResultWidth(CorpusFile.HelperResults, 0, 1, 32, 33),
      ResultWidth(CorpusFile.HelperResults, 0, 1, 32, 1),
      ResultWidth(CorpusFile.HelperResults, 1, 1, 32, 33),
      ResultWidth(CorpusFile.HelperResults, 0, 1, 176, 32),
      ResultCount(CorpusFile.HelperResults, 1, 2),
      ResultCount(CorpusFile.HelperResults, 2, 1),
      ManifestLine(0),
      ManifestHex(0),
      ManifestWidth(0, 32, 1),
      UnknownFile(0, Preview.of("README.md")),
      ManifestFiles(all.drop(1)),
      ManifestFiles(all :+ all.head)
    )
    expect
      .same(faults.map(Left(_)), parsed)
      // every case of the fault is among them, each once
      .and(expect.same(xyz.kd5ujc.crypto.CryptoRefusalCoverageSuite.kinds[CorpusFault].size, faults.distinctBy(_.ordinal).size))
      .and(
        expect.same(
          Right(
            Vector(
              StepResult.Small(ByteVector.low(32)),
              StepResult.PointOf(ByteVector.low(32)),
              StepResult.Bytes(ByteVector.low(32)),
              StepResult.Bytes(ByteVector.low(32)),
              StepResult.Bytes(ByteVector.low(176)),
              StepResult.Invalid
            )
          ),
          parseResults(
            CorpusFile.HelperResults,
            Vector(Step.Decode, Step.Decode, Step.Uniform, Step.Equation, Step.Transcript, Step.Transcript),
            Vector(
              s"x\tSMALL:${"00" * 32}",
              s"y\tPOINT:${"00" * 32}",
              s"u\t${"00" * 32}",
              s"e\t${"00" * 32}",
              s"t\t${"00" * 176}",
              "i\tINVALID"
            )
          ).map(_.map(_._2))
        )
      )
      .and(
        expect.same(
          Right(Vector("x" -> Verdict.Valid(ByteVector.low(64)))),
          parseVerdicts(CorpusFile.Expected, Vector(s"x\tVALID:${"00" * 64}"))
        )
      )
      .and(expect.same(Right(all), parseManifest(manifest).map(_.map(_._2))))
  }

  private def isNull(c: Cell): Boolean = c match {
    case Cell.Null     => true
    case Cell.Bytes(_) => false
  }

  /**
   * The rows the verifier is never called on, a `NULL` among their cells, and the oracle's verdict on them; every other
   * row is verified.
   */
  private def replay(
    name:         String,
    rowsFile:     CorpusFile,
    expectedFile: CorpusFile,
    count:        Int,
    valid:        Int,
    malformed:    Int,
    unverified:   Vector[String],
    refusals:     Vector[(String, VrfError)],
    built:        Vector[(String, Mutation)],
    builtCount:   Int
  ) =
    test(s"$name: $count oracle verdicts") {
      cats.effect.IO((rows(rowsFile), verdicts(expectedFile))).map {
        case (rs, expected) =>
          val actual = rs.map(r => r.id -> outcome(r))
          val mismatches = actual.zip(expected).filter { case (a, e) => a != e }
          val nulls = rs.filter(r => isNull(r.publicKey) || isNull(r.proof) || isNull(r.alpha)).map(_.id)
          val malformedRows = rs.filter(r => verified(r).exists(_.left.exists(_.kind == VrfErrorKind.Malformed)))
          val byId = rs.map(r => r.id -> r).toMap
          def refusal(id: String) = byId.get(id).flatMap(verified).flatMap(_.left.toOption)
          expect
            .same(built.map { case (id, m) => id -> Some(m.refusal) }, built.map { case (id, _) => id -> refusal(id) })
            .and(expect.same(builtCount, built.map(_._1).distinct.size))
            .and(expect.same(unverified, nulls))
            .and(
              expect.same(
                refusals,
                malformedRows.map(r => r.id -> verified(r).flatMap(_.left.toOption)).collect { case (id, Some(e)) => id -> e }
              )
            )
            .and(expect.same(unverified.map(_ -> Verdict.Malformed), expected.filter { case (id, _) => unverified.contains(id) }))
            .and(expect.same(count, rs.size))
            .and(expect.same(count, expected.size))
            .and(expect.same(count, rs.map(_.id).distinct.size))
            .and(expect.same(valid, expected.count { case (_, Verdict.Valid(_)) => true; case _ => false }))
            .and(expect.same(malformed, expected.count(_._2 == Verdict.Malformed)))
            .and(expect(mismatches.isEmpty, s"${mismatches.size} mismatches, first: ${mismatches.take(3).mkString("; ")}"))
      }
    }

  replay(
    "original corpus",
    CorpusFile.Vectors,
    CorpusFile.Expected,
    2048,
    3,
    27,
    Vector("v0", "v1", "v2").flatMap(v => Vector(s"$v-pk-null", s"$v-proof-null", s"$v-alpha-null")),
    // the verified malformed rows: each base vector's key and proof cut and extended by a byte, and emptied
    for {
      v                      <- Vector("v0", "v1", "v2")
      (part, subject, width) <- Vector(("pk", Subject.PublicKey(Vrf.Suite.Draft03), 32L), ("proof", Subject.Proof(Vrf.Suite.Draft03), 80L))
      n                      <- Vector(0L, width - 1, width + 1)
    } yield s"$v-$part-length-$n" -> VrfError.Malformed(subject, width, n),
    built("", Mutation.rerunnable),
    86
  )
  replay(
    "additional corpus",
    CorpusFile.Additional,
    CorpusFile.AdditionalResults,
    2338,
    3,
    0,
    Vector.empty,
    Vector.empty,
    built("rerun-", Mutation.rerunnable) ++ built("", _ => Mutation.boundaries),
    107
  )

  /** A key's or Gamma's special encoding: a small-order point decodes, a non-canonical y does not. */
  enum Encoding(val name: String, val decodes: Boolean) {
    case Zero extends Encoding("zero", true)
    case Identity extends Encoding("identity", true)
    case MinusOne extends Encoding("minus-one", true)
    case NegativeZero extends Encoding("negative-zero", true)
    case P extends Encoding("p", false)
    case PPlusOne extends Encoding("p-plus-one", false)
  }

  /**
   * How an invalid row was built from a base vector, and the refusal that follows from it apart from the verifier: a
   * key's or Gamma's special encoding, `s + kL`, another or a truncated message, or `s` set to a boundary value. The
   * oracle records only "invalid" for these; rows built by flipping bits are pinned by that verdict alone.
   */
  enum Mutation {
    case PublicKey(encoding: Encoding)
    case Gamma(encoding: Encoding)
    case SPlus(k: Int)
    case WrongMessage, TruncatedMessage
    case ScalarBoundary(s: BigInt)

    def name: String = this match {
      case PublicKey(e)      => s"pk-${e.name}"
      case Gamma(e)          => s"gamma-${e.name}"
      case SPlus(k)          => s"s-plus-${k}L"
      case WrongMessage      => "wrong-message"
      case TruncatedMessage  => "truncated-message"
      case ScalarBoundary(s) => s"scalar-boundary-$s"
    }

    def refusal: VrfError = this match {
      case PublicKey(e) if e.decodes       => VrfError.SmallOrderPublicKey
      case PublicKey(_)                    => VrfError.InvalidPublicKey
      case Gamma(e) if e.decodes           => VrfError.ChallengeMismatch
      case Gamma(_)                        => VrfError.InvalidGamma
      case SPlus(_)                        => VrfError.NonCanonicalScalar
      case WrongMessage | TruncatedMessage => VrfError.ChallengeMismatch
      case ScalarBoundary(s) if s >= Order => VrfError.NonCanonicalScalar
      case ScalarBoundary(_)               => VrfError.ChallengeMismatch
    }
  }

  /** The order L of the prime-order subgroup, as RFC 8032 writes it. */
  private lazy val Order: BigInt = (BigInt(1) << 252) + BigInt("27742317777372353535851937790883648493")

  object Mutation {

    /** Built from each base vector; a message is truncated only where the base message is not empty. */
    def rerunnable(base: Base): Vector[Mutation] =
      Encoding.values.toVector.map(PublicKey(_)) ++ Encoding.values.toVector.map(Gamma(_)) ++ (1 to 15).map(SPlus(_)) ++
      Vector(WrongMessage) ++ Option.unless(base.emptyMessage)(TruncatedMessage).toVector

    /** `s` at 0, 1, 2^252 - 1, L - 1, L, L + 1 and 2^256 - 1. */
    def boundaries: Vector[Mutation] =
      Vector(BigInt(0), BigInt(1), (BigInt(1) << 252) - 1, Order - 1, Order, Order + 1, (BigInt(1) << 256) - 1).map(ScalarBoundary(_))
  }

  /** The corpus's base vectors: RFC 8032's first three, the first with an empty message. */
  enum Base(val name: String, val emptyMessage: Boolean) {
    case V0 extends Base("v0", true)
    case V1 extends Base("v1", false)
    case V2 extends Base("v2", false)
  }

  /** The rows built from each base vector by `mutations`, by their ids in the corpus. */
  private def built(prefix: String, mutations: Base => Vector[Mutation]): Vector[(String, Mutation)] =
    Base.values.toVector.flatMap(b => mutations(b).map(m => s"$prefix${b.name}-${m.name}" -> m))

  private val profile = Vrf.Draft03Profile
  private def b(pt: Point) = Curve25519Maps.bytes(pt)

  private def helperRows: Vector[HelperRow] = read(CorpusFile.Helpers)(parseHelpers)

  /** The helper results, each line paired with the helper row on the same line. */
  private def stepResults(helpers: Vector[HelperRow]): Vector[(String, StepResult)] =
    read(CorpusFile.HelperResults)(parseResults(_, helpers.map(_.step), _))

  /** The four helper steps, evaluated with the production functions. */
  private def helper(row: HelperRow): StepResult = row.input match {
    case StepInput.Decode(in)                => decode(in)
    case StepInput.Uniform(in)               => uniform(in)
    case StepInput.Equation(p, q, c, s)      => equation((p, q, c, s))
    case StepInput.Transcript(pk, pi, alpha) => transcript((pk, pi, alpha))
  }

  private def decode(in: ByteVector): StepResult =
    Curve25519Maps
      .decodeDraft03(in)
      .fold(StepResult.Invalid)(p => if (Curve25519Maps.isSmallOrder(p)) StepResult.Small(b(p)) else StepResult.PointOf(b(p)))

  private def uniform(in: ByteVector): StepResult =
    Curve25519Maps.fromUniformDraft03(in).fold(StepResult.Invalid)(p => StepResult.Bytes(b(p)))

  private def equation(inputs: (ByteVector, ByteVector, ByteVector, ByteVector)): StepResult = {
    val (in, q, c, s) = inputs
    (Curve25519Maps.decodeDraft03(in), Curve25519Maps.decodeDraft03(q))
      .mapN((p, q) => StepResult.Bytes(b(profile.equation(p, q, Vrf.scalar16(c), Scalar.fromBytesModOrder(s.toArray)))))
      .getOrElse(StepResult.Invalid)
  }

  private def transcript(inputs: (ByteVector, ByteVector, ByteVector)): StepResult = {
    val (in, pi, alpha) = inputs
    val (gb, cb, sb) = (pi.take(32), pi.slice(32, 48), pi.drop(48))
    (for {
      y     <- Curve25519Maps.decodeDraft03(in).filterNot(Curve25519Maps.isSmallOrder)
      gamma <- Curve25519Maps.decodeDraft03(gb)
      s     <- Option.when(Curve25519Maps.le(sb) < Curve25519Maps.L)(Scalar.fromBytesModOrder(sb.toArray))
      h     <- Curve25519Maps.hashToCurveDraft03(b(y), alpha)
      u = profile.equation(y, Point.Basepoint, Vrf.scalar16(cb), s)
      v = profile.equation(gamma, h, Vrf.scalar16(cb), s)
    } yield
      StepResult.Bytes(
        b(h) ++ b(u) ++ b(v) ++ profile.challenge(in, b(h), gb, b(u), b(v)) ++
        Hasher[xyz.kd5ujc.core.hash.Sha512].digest(ByteVector(0x04, 0x03) ++ b(gamma.multiplyByCofactor())).bytes
      )).getOrElse(StepResult.Invalid)
  }

  List(Step.Decode -> 612, Step.Uniform -> 519, Step.Equation -> 240, Step.Transcript -> 2055).foreach {
    case (step, count) =>
      test(s"helper '${step.tag}': $count intermediate-step comparisons") {
        cats.effect.IO(helperRows).map(all => (all, stepResults(all))).map {
          case (all, expected) =>
            val rows = all.zip(expected).filter { case (r, _) => r.step == step }
            val mismatches = rows.filter { case (r, (id, e)) => r.id != id || helper(r) != e }
            expect
              .same(3426, all.size)
              .and(expect.same(3426, expected.size))
              .and(expect.same(count, rows.size))
              .and(expect(mismatches.isEmpty, s"${mismatches.size} mismatches, first: ${mismatches.take(2).mkString("; ")}"))
        }
      }
  }
}
