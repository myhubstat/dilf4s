package xyz.kd5ujc.jlvm.difffuzz

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Files

import cats.effect.{IO, Resource}
import cats.syntax.all._

import scala.concurrent.duration._

import xyz.kd5ujc.core.canonical.{BuiltValues, CanonicalJson, DecodeFailure, DecodeReason, Preview, TextPattern}
import xyz.kd5ujc.core.circe.CanonicalCirce
import xyz.kd5ujc.jlvm.{Jlvm, JlvmErrorKind, JlvmVectors, Op}
import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.{codec_errors => codecViews, jlvm_errors => views, jlvm_vectors => vectorModel}
import xyz.kd5ujc.test.fixtureAt

import io.circe.Json
import scodec.bits.ByteVector
import weaver.IOSuite

/**
 * The differential harness's own soundness (tools/difffuzz/README.md): the reference's records are the vectors' rows, a
 * seed gives the same cases every time, cases and records cross the transport unchanged and a record with anything more
 * or less is refused, every operation is generated at the root, and the reference keeps its metering rules at the
 * limits the generator places.
 */
object DiffFuzzSuite extends IOSuite {

  final case class Res(jlvm: Jlvm, corpus: Corpus, rows: Map[String, (Json, BigInt, Vector[views.JlvmWarning])]) {
    def attempt(c:   FuzzCase): Either[Fault, Record] = Evaluate.record(jlvm, c).leftMap(Fault.Evaluation(_))
    def reference(c: FuzzCase): Record = attempt(c).fold(e => throw Fault.Failure(e), identity)
    def generator: Generator = new Generator(corpus, attempt)
  }

  private val rows: IO[Map[String, (Json, BigInt, Vector[views.JlvmWarning])]] =
    IO.blocking(new String(Files.readAllBytes(JlvmVectors.path), UTF_8))
      .flatMap(text =>
        CanonicalJson
          .parse(text)
          .leftMap(WireError.Canonical(_))
          .flatMap(vectorModel.JlvmVectors.codec.decoder.decode(_).leftMap(WireError.Decode(_)))
          .leftMap(WireError.Failure(_))
          .liftTo[IO]
      )
      .flatMap(_.cases.traverse { row =>
        vectorModel.JlvmOutcome.codec
          .encode(row.outcome)
          .flatMap(CanonicalCirce.toCirce)
          .leftMap(e => WireError.Failure(WireError.Canonical(e)))
          .liftTo[IO]
          .map(out => row.name -> (out.mapObject(_.remove("json")), row.gasUsed, row.warnings))
      }.map(_.toMap))

  def sharedResource: Resource[IO, Res] = Resource.eval((Jlvm.reference[IO], Corpus.load, rows).mapN(Res.apply))

  private val seed = 20261109L

  pureTest("a fault message cannot masquerade as the deadline") {
    val fault = Fault.ReferenceThrew(new IllegalStateException("cut off by the run's deadline"))
    val failed = Replies(Left(fault), Vector(Peer.Rust -> Left(fault)))
    val late = Replies(Left(fault), Vector(Peer.Rust -> Left(Fault.Transport(Child.Error.Deadline))))
    expect(!failed.late, "a reference exception remains a fault")
      .and(expect(late.late, "the typed deadline marks an unanswered case"))
      .and(expect.same(Set(Diff("scala", Field.Fault)), DiffFuzz.signature(FuzzCase("x", FuzzCase.Source.Surface("1"), "null"), failed)))
  }

  test("a position in JSON text is counted as each runner counts it: UTF-16 units in TypeScript, UTF-8 bytes in Rust") { res =>
    // a number refused in the data is the data's reason; in the program's surface, the canonical reader's
    def number(offset: Long): Record.Outcome =
      Record.Outcome.Error(
        views.JlvmError.Malformed(views.JlvmMalformedReason.Data(codecViews.CanonicalError.InvalidNumber(Some(2L), Some(offset), None)))
      )
    def inProgram(offset: Long): Record.Outcome =
      Record.Outcome.Error(
        views.JlvmError.Malformed(
          views.JlvmMalformedReason.Canonical(codecViews.CanonicalError.InvalidNumber(Some(2L), Some(offset), None))
        )
      )
    def offsets(c: FuzzCase): (Record.Outcome, Record.Outcome, Record.Outcome) = {
      val r = res.reference(c)
      (r.outcome, Evaluate.measured(c, Peer.Ts.units, r).outcome, Evaluate.measured(c, Peer.Rust.units, r).outcome)
    }
    def data(text: String) = FuzzCase("x", FuzzCase.Source.Surface("1"), text)
    // a two-byte character, one unit; a character past the BMP, two units and four bytes; in the program's surface
    IO.delay {
      expect
        .same((number(5), number(5), number(6)), offsets(data("{\"\u00e9\":01}")))
        .and(expect.same((number(6), number(6), number(8)), offsets(data("{\"\ud83d\ude00\":01}"))))
        .and(
          expect
            .same(
              (inProgram(12), inProgram(12), inProgram(13)),
              offsets(FuzzCase("x", FuzzCase.Source.Surface("{\"cat\":[\"\u00e9\",01]}"), "null"))
            )
        )
        // after ASCII the counts agree
        .and(expect.same((number(5), number(5), number(5)), offsets(data("{\"a\":01}"))))
    }
  }

  pureTest("transport source ambiguity retains which source fields were supplied") {
    val both = """{"name":"x","program":"31","form":"01","data":"6e756c6c"}"""
    val neither = """{"name":"x","data":"6e756c6c"}"""
    expect
      .same(Left(WireError.SourceChoice("x", true, true)), FuzzCase.fromTransport(both))
      .and(expect.same(Left(WireError.SourceChoice("x", false, false)), FuzzCase.fromTransport(neither)))
  }

  pureTest("wire outcomes carry the whole typed error and refuse an unknown kind or site with the codec's refusal") {
    def row(outcome: String) = s"""{"name":"x","outcome":$outcome,"gasUsed":1,"warnings":[]}"""
    val typed = Record(
      "x",
      None,
      Record.Outcome.Error(views.JlvmError.Arithmetic(Op.Div, views.JlvmArithmeticReason.DivisionByZero)),
      1L,
      Vector.empty
    )
    expect
      .same(Right(typed), Record.fromLine(row("""{"error":{"kind":"Arithmetic","op":"/","reason":{"kind":"DivisionByZero"}}}""")))
      .and(
        expect.same(
          Left(
            WireError.Decode(
              DecodeFailure(List(PathSegment.Key(Preview.of("kind"))), DecodeReason.UnknownTextAlternative(Preview.of("unknown")))
            )
          ),
          Record.fromLine(row("""{"error":{"kind":"unknown"}}"""))
        )
      )
      .and(
        expect.same(
          Left(
            WireError.Decode(
              DecodeFailure(List(PathSegment.Key(Preview.of("op"))), DecodeReason.UnknownTextAlternative(Preview.of("unknown")))
            )
          ),
          Record.fromLine(row("""{"error":{"kind":"Arithmetic","op":"unknown","reason":{"kind":"DivisionByZero"}}}"""))
        )
      )
      .and(
        expect.same(
          Left(WireError.Keys(Set("error"), Set.empty, Set("error", "op"))),
          Record.fromLine(row("""{"error":{"kind":"Limit"},"op":"/"}"""))
        )
      )
  }

  pureTest("typed outcome bytes cannot normalize away a wire discrepancy") {
    def row(hex: String) = s"""{"name":"x","outcome":{"cbor":"$hex"},"gasUsed":1,"warnings":[]}"""
    expect
      .same(Left(WireError.InvalidHex(Preview.of("zz"))), Record.fromLine(row("zz")))
      .and(expect.same(Left(WireError.NonCanonicalHex(Preview.of("F4"))), Record.fromLine(row("F4"))))
      .and(
        expect.same(Right(Record("x", None, Record.Outcome.Value(ByteVector(0xf4)), 1L, Vector.empty)), Record.fromLine(row("f4")))
      )
  }

  test("a malformed built binding remains a runner fault with its exact cause") { res =>
    IO {
      val c = FuzzCase(
        "invalid recipe",
        FuzzCase.Source.Surface("1"),
        "null",
        built = Vector("a" -> Json.obj("leaf" -> Json.fromString("zz")))
      )
      expect.same(
        Left(
          Evaluate.Error.Binding(
            "a",
            BuiltValues.ReadError.Decode(
              DecodeFailure(List(PathSegment.Key(Preview.of("leaf"))), DecodeReason.PatternMismatch(TextPattern.Hex, Preview.of("zz")))
            )
          )
        ),
        Evaluate.record(res.jlvm, c)
      )
    }
  }

  pureTest("a reference fault during the unlimited metering check is preserved") {
    val fault = Fault.MissingReply
    val c = FuzzCase("metered", FuzzCase.Source.Surface("1"), "null", gasLimit = Some(1L))
    val r = Record(c.name, Some("01"), Record.Outcome.Value(ByteVector(1)), 1L, Vector.empty)
    expect.same(Left(fault), Evaluate.metered(_ => Left(fault), c, r))
  }

  test("a fault during gas-case generation survives a later successful reply") { res =>
    IO {
      val fault = Fault.MissingReply
      val gen = new Generator(res.corpus, _ => Left(fault), Some(CaseSource.Grammar))
      val generated = (0L until 30L).iterator.map(gen(seed, _)).find(_.referenceFault.nonEmpty)
      val result = generated.map { g =>
        val successful = Right(Record(g.c.name, None, Record.Outcome.Value(ByteVector(1)), 0L, Vector.empty))
        g.replies(Replies(successful, Vector(Peer.Rust -> successful))).scala
      }
      expect.same(Some(Left(fault)), result)
    }
  }

  test("a generation-time fault is saved without a contradictory successful shrink replay") { res =>
    Resource
      .make(IO.blocking(Files.createTempDirectory("difffuzz-reference-fault"))) { out =>
        IO.blocking {
          Files.deleteIfExists(out.resolve("findings.jsonl"))
          Files.delete(out)
        }
      }
      .use { out =>
        val fault = Fault.MissingReply
        val c = FuzzCase("generation fault", FuzzCase.Source.Surface("1"), "null")
        val g = Generated(c, CaseSource.Grammar, false, Some(fault))
        val successful = Right(Record(c.name, None, Record.Outcome.Value(ByteVector(1)), 0L, Vector.empty))
        val replies = g.replies(Replies(successful, Vector(Peer.Rust -> successful)))
        val options = Options(out = out, shrinkBudget = 1)
        for {
          stats <- DiffFuzz.judge(options, new DiffFuzz.Runners(res.jlvm, Vector.empty), Child.Never, Vector(g), Vector(replies), Stats())
          saved <- IO.blocking(new String(Files.readAllBytes(Options.findings(options)), UTF_8))
          rows  <- saved.linesIterator.toList.traverse(io.circe.parser.parse(_)).liftTo[IO]
        } yield
          expect
            .same(Vector(Finding(Set(Diff("scala", Field.Fault)), c, c, replies, CaseSource.Grammar)), stats.findings)
            .and(expect.same(List(Right("found")), rows.map(_.hcursor.get[String]("stage"))))
      }
  }

  test("the reference's record of every jlvm_v4.json case is the case's row: its outcome, gas and warnings") { res =>
    val cases = res.corpus.all
    cases.traverse(c => IO.defer(res.attempt(c).leftMap(Fault.Failure(_)).liftTo[IO]).tupleLeft(c)).map { records =>
      val coverage = expect
        .same(3567, cases.size)
        .and(expect.same(3567, res.rows.size))
        .and(expect.same(res.rows.keySet, cases.map(_.name).toSet))
      records.foldLeft(coverage) {
        case (acc, (c, record)) =>
          val row = res.rows.get(c.name)
          acc
            .and(expect(Some(Record.outcomeJson(record.outcome)) == row.map(_._1), s"${c.name}: outcome"))
            .and(expect(Some(BigInt(record.gasUsed)) == row.map(_._2), s"${c.name}: gas"))
            .and(expect(Some(record.warnings) == row.map(_._3.map(Record.warning)), s"${c.name}: complete ordered warnings"))
      }
    }
  }

  test("--source selects exactly the generator's sources: replay is refused while the options are read") { res =>
    IO {
      expect
        .same(res.generator.names.toSet, CaseSource.generated.toSet)
        .and(
          expect.same(
            Left(Options.Error.UnknownSource("replay", CaseSource.generated.map(_.wire))),
            Options.parse(List("--source", "replay"))
          )
        )
        .and(expect.same(Right(Some(CaseSource.Text)), Options.parse(List("--source", "text")).map(_.source)))
    }
  }

  test("a seed generates the same cases every time, and each case alone") { res =>
    IO {
      val (a, b) = (res.generator, res.generator)
      val first = (0L until 300L).map(a(seed, _))
      val again = (0L until 300L).map(b(seed, _))
      val alone = List(0L, 17L, 299L).map(i => b(seed, i))
      expect(first == again, "two generators agree")
        .and(expect.same(List(first(0), first(17), first(299)), alone))
        .and(expect(first.map(_.c).distinct.size > 250, s"the cases differ: ${first.map(_.c).distinct.size} distinct"))
    }
  }

  test("every generated case crosses the transport unchanged, as well-formed UTF-8") { res =>
    IO {
      val gen = res.generator
      (0L until 600L).map(gen(seed + 1, _).c).foldLeft(success) { (acc, c) =>
        val texts = (c.source match {
          case FuzzCase.Source.Surface(t) => List(t)
          case FuzzCase.Source.Form(_)    => Nil
        }) ++ List(c.data) ++ c.env.flatMap { case (k, v) => List(k, v) }
        val wellFormed = texts.forall(t => new String(t.getBytes(UTF_8), UTF_8) == t)
        acc
          .and(expect.same(Right(c), FuzzCase.fromTransport(FuzzCase.transport(c))))
          .and(expect(wellFormed, s"${c.name}: a lone surrogate in the text"))
      }
    }
  }

  test("a record reads back as itself, and a record with a key more or less is refused") { res =>
    IO {
      val gen = res.generator
      val records = (0L until 300L).map(i => res.reference(gen(seed + 2, i).c))
      val withExtra = (r: Record) => Record.json(r).mapObject(_.add("json", Json.fromString("1"))).noSpaces
      val withoutGas = (r: Record) => Record.json(r).mapObject(_.remove("gasUsed")).noSpaces
      val extraInOutcome = """{"name":"x","outcome":{"cbor":"01","json":"1"},"gasUsed":1,"warnings":[]}"""
      val required = Set("name", "outcome", "gasUsed", "warnings")
      val optional = Set("program")
      def keys(r: Record): Set[String] = Record.json(r).asObject.toList.flatMap(_.keys).toSet
      records
        .foldLeft(success) { (acc, r) =>
          acc
            .and(expect.same(Right(r), Record.fromLine(Record.json(r).noSpaces)))
            .and(expect.same(Left(WireError.Keys(required, optional, keys(r) + "json")), Record.fromLine(withExtra(r))))
            .and(expect.same(Left(WireError.Keys(required, optional, keys(r) - "gasUsed")), Record.fromLine(withoutGas(r))))
        }
        .and(expect.same(Left(WireError.Keys(Set("cbor"), Set.empty, Set("cbor", "json"))), Record.fromLine(extraInOutcome)))
    }
  }

  pureTest("a replay never writes its findings over the file it replays, wherever that file is") {
    val outs = List("target/difffuzz", ".", "target/difffuzz/x")
    val inputs = List(
      "target/difffuzz/findings.jsonl",
      "findings.jsonl",
      "target/difffuzz/replayed-findings.jsonl",
      "./target/difffuzz/findings.jsonl"
    )
    val pairs = for {
      out <- outs
      in  <- inputs
    } yield (out, in)
    pairs.foldLeft(success) {
      case (acc, (out, in)) =>
        Options
          .parse(List("--replay", in, "--out", out))
          .fold(
            e => Left(e).fixtureAt(s"--replay $in --out $out"),
            o => {
              val written = Options.findings(o).toAbsolutePath.normalize
              acc.and(expect(written != java.nio.file.Paths.get(in).toAbsolutePath.normalize, s"--replay $in --out $out writes $written"))
            }
          )
    }
  }

  test("a runner that hangs on every line is cut off at the deadline: each line is late, none is blamed, none waits") { _ =>
    val log = Files.createTempFile("difffuzz-hang", ".stderr")
    // `; :` keeps the shell alive with sleep as its child, in every shell: killing the shell alone would not end the read
    Child("hang", List("sh", "-c", "sleep 600; :"), java.nio.file.Paths.get("").toAbsolutePath, log.toFile).use { child =>
      IO.monotonic.flatMap { start =>
        child
          .run(Vector("a", "b", "c"), stall = 60.seconds, deadline = start + 2.seconds)
          .flatMap(replies => IO.monotonic.map(end => (replies, end - start)))
      }
    }
      .guarantee(IO.blocking(Files.deleteIfExists(log)).void)
      .map {
        case (replies, took) =>
          expect
            .same(Vector.fill(3)(Left(Child.Error.Deadline)), replies)
            .and(expect(took < 30.seconds, s"took $took: a stall of 60 s per line would have taken 180 s"))
      }
  }

  test("a runner that answers without reading its input, then hangs, is still cut off at the deadline") { _ =>
    val log = Files.createTempFile("difffuzz-deaf", ".stderr")
    // three lines of 200 KB: past any pipe's capacity, so the writer blocks while the replies are already read
    val lines = Vector.fill(3)("x" * 200000)
    Child("deaf", List("sh", "-c", "echo a; echo b; echo c; sleep 600; :"), java.nio.file.Paths.get("").toAbsolutePath, log.toFile).use {
      child =>
        IO.monotonic.flatMap { start =>
          child
            .run(lines, stall = 60.seconds, deadline = start + 2.seconds)
            .flatMap(replies => IO.monotonic.map(end => (replies, end - start)))
        }
    }
      .guarantee(IO.blocking(Files.deleteIfExists(log)).void)
      .map {
        case (replies, took) =>
          expect
            .same(Vector("a", "b", "c").map(Right(_)), replies)
            .and(expect(took < 30.seconds, s"took $took: the blocked writer outlived the deadline"))
      }
  }

  test("every operation is the root of a generated case, and the reader refuses exactly these cases, by source and kind") { res =>
    IO {
      val gen = res.generator
      val read = (0L until 4000L).map { i =>
        val g = gen(seed + 3, i)
        g.source -> (g.c.source match {
          case FuzzCase.Source.Surface(t) => xyz.kd5ujc.jlvm.Parser.parse(t).map(_.expr)
          case FuzzCase.Source.Form(b)    => xyz.kd5ujc.jlvm.Parser.decode(b).map(_.expr)
        })
      }
      val roots = read
        .flatMap(_._2.toOption)
        .collect {
          case xyz.kd5ujc.jlvm.Expr.Apply(op, _)  => op
          case xyz.kd5ujc.jlvm.Expr.Spread(op, _) => op
        }
        .toSet
      // every refusal, counted by the source that made it and its kind: none is dropped unseen
      val refused = read.collect { case (source, Left(e)) => (source, e.kind) }.groupMapReduce(identity)(_ => 1)(_ + _)
      val expected = Map(
        (CaseSource.Grammar, JlvmErrorKind.Malformed)      -> 74,
        (CaseSource.Grammar, JlvmErrorKind.Limit)          -> 5,
        (CaseSource.Crypto, JlvmErrorKind.Malformed)       -> 7,
        (CaseSource.FromCorpus, JlvmErrorKind.Malformed)   -> 158,
        (CaseSource.FromCorpus, JlvmErrorKind.Limit)       -> 4,
        (CaseSource.SharedVector, JlvmErrorKind.Malformed) -> 4,
        (CaseSource.Deep, JlvmErrorKind.Limit)             -> 21,
        (CaseSource.Text, JlvmErrorKind.Malformed)         -> 205,
        (CaseSource.Text, JlvmErrorKind.Limit)             -> 1,
        // 42 of them hold a literal with no JSON surface form (jlvm.md section 1), each named below
        (CaseSource.Form, JlvmErrorKind.Malformed) -> 367,
        (CaseSource.Form, JlvmErrorKind.Limit)     -> 25
      )
      // each refusal for a literal with no surface form, by the index of its case and its whole reason: the generator
      // places rationals at the digit and scale bounds and with no terminating decimal, and hex text, in literals,
      // defaults and whole programs, so every JLVM's check meets them
      val overLong: xyz.kd5ujc.jlvm.JlvmError.MalformedReason = xyz.kd5ujc.jlvm.JlvmError.MalformedReason.Render(
        xyz.kd5ujc.core.canonical.CanonicalJson.RenderError
          .Canonical(xyz.kd5ujc.core.canonical.CanonicalError.NotJsonRepresentable(xyz.kd5ujc.core.canonical.NotJson.OverLongNumber))
      )
      val nonTerminating: xyz.kd5ujc.jlvm.JlvmError.MalformedReason = xyz.kd5ujc.jlvm.JlvmError.MalformedReason.Render(
        xyz.kd5ujc.core.canonical.CanonicalJson.RenderError.Canonical(
          xyz.kd5ujc.core.canonical.CanonicalError.NotJsonRepresentable(xyz.kd5ujc.core.canonical.NotJson.NonTerminatingRational)
        )
      )
      val hexText: xyz.kd5ujc.jlvm.JlvmError.MalformedReason = xyz.kd5ujc.jlvm.JlvmError.MalformedReason.HexTextSurface
      val unwritable = read.zipWithIndex.collect {
        case ((_, Left(xyz.kd5ujc.jlvm.JlvmError.Malformed(r: xyz.kd5ujc.jlvm.JlvmError.MalformedReason.Render))), i) => (i, r)
        case ((_, Left(xyz.kd5ujc.jlvm.JlvmError.Malformed(xyz.kd5ujc.jlvm.JlvmError.MalformedReason.HexTextSurface))), i) =>
          (i, xyz.kd5ujc.jlvm.JlvmError.MalformedReason.HexTextSurface)
      }
      expect
        .same(Set.empty[Op], Op.values.toSet -- roots)
        .and(expect.same(expected, refused))
        .and(
          expect.same(
            List(
              263  -> overLong,
              280  -> overLong,
              297  -> overLong,
              336  -> overLong,
              545  -> hexText,
              559  -> hexText,
              701  -> overLong,
              796  -> nonTerminating,
              884  -> hexText,
              1067 -> overLong,
              1172 -> hexText,
              1201 -> overLong,
              1221 -> overLong,
              1257 -> overLong,
              1329 -> hexText,
              1600 -> overLong,
              1847 -> overLong,
              1981 -> hexText,
              2014 -> hexText,
              2179 -> overLong,
              2202 -> overLong,
              2343 -> overLong,
              2519 -> overLong,
              2534 -> overLong,
              2617 -> nonTerminating,
              2648 -> overLong,
              2923 -> overLong,
              3191 -> overLong,
              3406 -> hexText,
              3432 -> overLong,
              3493 -> overLong,
              3496 -> hexText,
              3505 -> overLong,
              3591 -> hexText,
              3618 -> overLong,
              3627 -> overLong,
              3640 -> hexText,
              3693 -> overLong,
              3703 -> overLong,
              3745 -> hexText,
              3844 -> overLong,
              3895 -> overLong
            ),
            unwritable.toList
          )
        )
        // the same counts, each named, so a moved count says which source and kind moved
        .and(expected.toList.foldMap { case (key, n) => expect(refused.get(key).contains(n), s"$key: $n, got ${refused.get(key)}") })
    }
  }

  test("the reference keeps its metering rules at the limits the generator places: the exact cost, one below, inside") { res =>
    IO {
      val gen = res.generator
      val limited = (0L until 3000L).map(gen(seed + 4, _)).filter(_.c.gasLimit.isDefined)
      limited.foldLeft(expect(limited.count(_.boundary) > 200, s"${limited.count(_.boundary)} cases at their exact cost or one below")) {
        (acc, g) =>
          acc.and(
            expect(
              Evaluate.metered(res.attempt, g.c, res.reference(g.c)) == Right(true),
              s"${g.c.name}: ${FuzzCase.row(g.c).noSpaces.take(300)}"
            )
          )
      }
    }
  }
}
