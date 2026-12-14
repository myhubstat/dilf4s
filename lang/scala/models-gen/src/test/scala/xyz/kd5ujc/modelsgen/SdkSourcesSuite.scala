package xyz.kd5ujc.modelsgen

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}

import cats.effect.{IO, Resource}
import cats.syntax.all._

import xyz.kd5ujc.test.fixtureAt

import weaver.SimpleIOSuite

/**
 * The TypeScript and Rust models and the Python error modules committed under `lang/` are exactly what the generator
 * makes of `shared/schemas` today: same files, same bytes, nothing left over from a removed schema. CI runs this, so
 * stale SDK models fail it.
 */
object SdkSourcesSuite extends SimpleIOSuite {

  pureTest("the generator boundary retains structured errors and underlying I/O causes") {
    val original = new java.io.IOException("fixture")
    val io = GenError.Io("schema.cddl", original)
    val parse = GenError.UnresolvedName("scope", "rule")
    expect
      .same(io, GenError.Failure(io).error)
      .and(expect(GenError.Failure(io).getCause eq original))
      .and(expect.same(parse, GenError.Failure(parse).error))
      .and(expect.same("unresolved name `rule` in scope", GenError.Failure(parse).getMessage))
  }

  pureTest("native integer selection uses exact signed and unsigned boundaries") {
    val u32 = (BigInt(1) << 32) - 1
    val u64 = (BigInt(1) << 64) - 1
    val cases = Vector(
      (BigInt(0), BigInt(0), Some(NativeInteger.U32)),
      (BigInt(0), u32, Some(NativeInteger.U32)),
      (BigInt(0), u32 + 1, Some(NativeInteger.U64)),
      (BigInt(0), u64, Some(NativeInteger.U64)),
      (BigInt(0), u64 + 1, None),
      (BigInt(Int.MinValue), BigInt(Int.MaxValue), Some(NativeInteger.I32)),
      (BigInt(Int.MinValue) - 1, BigInt(Int.MaxValue), Some(NativeInteger.I64)),
      (BigInt(-1), BigInt(Int.MaxValue) + 1, Some(NativeInteger.I64)),
      (BigInt(Long.MinValue), BigInt(Long.MaxValue), Some(NativeInteger.I64)),
      (BigInt(Long.MinValue) - 1, BigInt(0), None),
      (BigInt(-1), BigInt(Long.MaxValue) + 1, None)
    )
    cases.foldMap { case (lo, hi, expected) => expect.same((lo, hi, expected), (lo, hi, NativeInteger.forRange(lo, hi))) }
  }

  pureTest("literal placement refusals remain typed in each native emitter") {
    val rule = QName("t", "r")
    val literal = FieldType.LitInt(1)
    val alias = QName("other", "hidden")
    val cases = Vector(
      ModelRule.Alias(FieldType.TextMap(literal))                                             -> ProfileRefusal.LiteralOutsideRecord,
      ModelRule.Record(Vector(ProfileField("items", false, FieldType.Vec(literal, 0, None)))) -> ProfileRefusal.LiteralOutsideRecord,
      ModelRule.Record(Vector(ProfileField("version", false, FieldType.Ref(alias))))          -> ProfileRefusal.LiteralOutsideRecord,
      ModelRule.Alias(FieldType.Vec(FieldType.Ref(alias), 0, None))                           -> ProfileRefusal.LiteralOutsideRecord,
      ModelRule.Alias(FieldType.Vec(literal, 0, None))                                        -> ProfileRefusal.LiteralOutsideRecord,
      ModelRule.Record(Vector(ProfileField("version", true, literal, Vector.empty)))          -> ProfileRefusal.OptionalLiteral("version")
    )
    cases.foldMap {
      case (model, reason) =>
        val models = Map(rule -> model, alias -> ModelRule.Alias(literal))
        val rust = new RustEmitter(models).module("t")
        val go = new GoEmitter(models).module("t")
        def expected(language: Language) =
          Left(GenError.Unsupported(rule.toString, UnsupportedFeature.OutsideProfile(ProfileRefusal.ForLanguage(language, reason))))
        expect.same(expected(Language.Rust), rust).and(expect.same(expected(Language.Go), go))
    }
  }

  private def committed(dir: Path, suffix: String): IO[Map[String, String]] =
    SdkSources
      .listFiles(dir, suffix)
      .flatMap(_.traverse(p => IO.blocking(Files.readString(p, UTF_8)).map(p.getFileName.toString -> _)))
      .map(_.toMap)

  private val generated: IO[SdkSources] =
    SdkSources
      .readSchemas(java.nio.file.Paths.get("shared", "schemas"))
      .flatMap(s => IO.fromEither(SdkSources.generate(s).leftMap(e => GenError.Failure(e))))

  private def compare(
    language: String,
    dir:      Path,
    suffix:   String,
    fresh:    Vector[(String, String)],
    command:  String = SdkSources.Regenerate
  ): IO[weaver.Expectations] =
    committed(dir, suffix).map { files =>
      val expected = fresh.toMap
      val stale = expected.collect { case (name, src) if !files.get(name).contains(src) => name }.toList.sorted
      val extra = files.keySet.diff(expected.keySet).toList.sorted
      expect(
        stale.isEmpty && extra.isEmpty,
        s"$language models in $dir are stale (${(stale ++ extra).mkString(", ")}); regenerate with: $command"
      )
    }

  test("committed TypeScript models match shared/schemas") {
    generated.flatMap(g => compare("TypeScript", SdkSources.TypeScriptDir, ".ts", g.typescript))
  }

  // core's combinators freeze every codec they build, with its shape (codec.ts), so a module exporting only these holds
  // nothing a caller can change; core's frozen.test.ts walks the committed modules at run time
  test("TypeScript: every emitted constant is a codec built by core's combinators, or a number, so all are frozen") {
    generated.map { g =>
      val exported = g.typescript.flatMap { case (file, src) => src.linesIterator.filter(_.startsWith("export ")).map(file -> _) }
      val constant =
        """export const [A-Za-z][A-Za-z0-9_]*(?:: c\.Codec<[A-Za-z][A-Za-z0-9_]*>)? = (?:c\.[a-z][A-Za-z]*\b.*|-?[0-9]+n?;)""".r
      val declaration = """export (?:interface|type) .*|export \* as [A-Za-z][A-Za-z0-9]* from .*""".r
      val loose = exported.filterNot { case (_, line) => constant.matches(line) || declaration.matches(line) }
      expect(loose.isEmpty, s"exports neither a combinator's codec, a number nor a type: ${loose.take(5).mkString(", ")}")
        .and(expect.same(583, exported.count { case (_, line) => constant.matches(line) }))
    }
  }

  test("committed Rust models match shared/schemas") {
    generated.flatMap(g => compare("Rust", SdkSources.RustDir, ".rs", g.rust))
  }

  test("committed Python error modules match shared/schemas: a module per family and the package's __init__.py") {
    generated.flatMap(g => compare("Python", SdkSources.PythonDir, ".py", g.python).map(_.and(expect.same(81, g.python.size))))
  }

  test("committed Rust emitter fixtures match their schemas") {
    SdkSources
      .readSchemas(SdkSources.RustFixtureSchemas)
      .flatMap(s => IO.fromEither(SdkSources.generate(s, "lang/rust/fixtures/schemas").leftMap(e => GenError.Failure(e))))
      .flatMap(g => compare("Rust fixture", SdkSources.RustFixtureDir, ".rs", g.rust, SdkSources.RegenerateFixtures))
  }

  pureTest("an alias of another module's alias names that module's types from the consuming module") {
    val a = "item = { \"x\": uint }\nitems = [* item]\n"
    val b = ";# import a as a\nagain = a.items\n"
    val out = SdkSources.generate(Vector("a" -> a, "b" -> b)).map(_.rust.toMap.getOrElse("b.rs", ""))
    expect(
      out.exists(_.contains("pub const AGAIN: c::VecOf<c::ModelOf<super::a::Item>> = super::a::ITEMS;")),
      out.map(identity).fixtureAt("the generated sources")
    )
  }

  private def gen(cddl: String): Either[GenError, SdkSources] = SdkSources.generate(Vector("t" -> cddl))

  private def outside(e: Either[GenError, ?]): Boolean =
    e.swap.exists { case GenError.Unsupported(_, UnsupportedFeature.OutsideProfile(_)) => true; case _ => false }

  pureTest("a .regexp outside the shared patterns is a generator error in every language") {
    val cddl = "r = text .regexp \"[a-z]+\"\n"
    expect(outside(gen(cddl)), "SDKs").and(expect(outside(Main.generate(Vector("t" -> cddl), "p")), "Scala"))
  }

  pureTest("a sized pattern bounds a text's length and its alphabet in every language, the size checked first") {
    val cddl = "r = (text .size (0..8)) .regexp \"([0-9a-f]{2})*\"\n"
    val sdks = gen(cddl)
    val scala = Main.generate(Vector("t" -> cddl), "p").map(_.foldMap(_._2))
    val go = SdkSources.generate(Vector("t" -> cddl)).map(_.go.toMap.getOrElse(GoEmitter.pathOf("t"), ""))
    expect(
      sdks.exists(_.rust.toMap.getOrElse("t.rs", "").contains("c::SizedMatching { pattern: c::TextPattern::Hex, lo: 0, hi: Some(8) }")),
      sdks.map(_.rust.toMap.getOrElse("t.rs", "")).fixtureAt("the Rust sources")
    )
      .and(
        expect(sdks.exists(_.typescript.toMap.getOrElse("t.ts", "").contains("c.sizedMatching(\"([0-9a-f]{2})*\", 0, 8)")), "TypeScript")
      )
      .and(expect(go.exists(_.contains("core.SizedMatching{Pattern: core.PatternHex, Lo: 0, Hi: core.Some(8)}")), "Go"))
      .and(expect(scala.exists(_.contains("Codec.sizedMatching(xyz.kd5ujc.core.canonical.TextPattern.Hex, 0, Some(8))")), "Scala"))
  }

  pureTest("a sized pattern outside the shared patterns is a generator error in every language") {
    val cddl = "r = (text .size (0..8)) .regexp \"[a-z]+\"\n"
    expect(outside(gen(cddl)), "SDKs").and(expect(outside(Main.generate(Vector("t" -> cddl), "p")), "Scala"))
  }

  pureTest("Rust boxes a field that holds its own type, and nothing else") {
    val out =
      gen("e = a / b\na = { \"x\": e, \"y\": f }\nb = { \"z\": uint }\nf = { \"w\": uint }\n").map(_.rust.toMap.getOrElse("t.rs", ""))
    expect(out.exists(_.contains("pub x: Box<E>,")), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains("pub y: F,")), "an acyclic field is held by value"))
  }

  pureTest("Rust walks a model that holds itself with stacks of its own, and derives the rest") {
    val out = rust("e = a / b\na = { \"x\": e, \"y\": [* e] }\nb = { \"z\": uint }\nf = { \"w\": uint }\n")
    val walked =
      List(
        "impl core::clone::Clone for E {",
        "impl core::cmp::PartialEq for E {",
        "impl core::cmp::Eq for E {}",
        "impl core::fmt::Debug for E {",
        "impl core::ops::Drop for E {"
      )
    expect(out.exists(s => walked.forall(s.contains)), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(!_.contains("#[derive(Clone, Debug, PartialEq, Eq)]\npub enum E")), "the choice derives none of them"))
      .and(expect(out.exists(_.contains("fn leaf() -> Self {\n        Self::B(B { z: 0 })\n    }")), "its leaf holds none of it"))
      .and(expect(out.exists(_.contains("#[derive(Clone, Debug, PartialEq, Eq)]\npub struct A {")), "an alternative derives them"))
      .and(expect(out.exists(_.contains("#[derive(Clone, Debug, PartialEq, Eq)]\npub struct F {")), "an acyclic record too"))
      .and(
        expect.same(
          Right(List.fill(5)(Set("E"))),
          out.map(s =>
            List("clone::Clone", "cmp::PartialEq", "cmp::Eq", "fmt::Debug", "ops::Drop")
              .map(t => s"impl core::$t for (\\w+)".r.findAllMatchIn(s).map(_.group(1)).toSet)
          )
        )
      )
  }

  pureTest("Rust's walks leave a value of the type where a child was: a family's kind, or an array the schema refuses") {
    val family = rust(
      "s-kind = \"A\" / \"B\"\ns = { \"kind\": \"A\", \"n\": uint // \"kind\": \"B\" }\nnode = { ? \"next\": node, \"status\": s }\n",
      "t-vectors"
    )
    val previewed = rust(
      "preview = { \"head\": text, \"length\": uint .le 9007199254740991 }\ns-kind = \"A\"\ns = { \"kind\": \"A\", \"p\": preview }\n" +
      "node = { ? \"next\": node, \"status\": s }\n",
      "t-vectors"
    )
    val nonEmpty = rust("node = { \"children\": [1* node] }\n")
    def leaf(value: String) = s"fn leaf() -> Self {\n        $value\n    }"
    expect(family.exists(_.contains(leaf("Self { next: None, status: S::B }"))), family.map(identity).fixtureAt("the family's"))
      .and(
        expect(
          previewed.exists(_.contains(leaf("Self { next: None, status: S::A { p: c::Preview::of(\"\") } }"))),
          previewed.map(identity).fixtureAt("the preview's")
        )
      )
      .and(expect(nonEmpty.exists(_.contains(leaf("Self { children: Vec::new() }"))), nonEmpty.map(identity).fixtureAt("the array's")))
  }

  pureTest("Rust's equality checks a node's fields and shape, the cheap first, before it pushes the nodes it holds") {
    val out = rust("e = a / b\na = { \"x\": e, \"t\": text, \"y\": [* e], \"z\": uint }\nb = { \"z\": uint }\n")
    val matched =
      "(Self::A(a), Self::A(b)) => {\n" +
      "                let agree = a.t.len() == b.t.len() && a.y.len() == b.y.len() && a.z == b.z && a.t == b.t;\n" +
      "                if !agree {\n" +
      "                    return false;\n" +
      "                }\n" +
      "                out.push((&a.x, &b.x));\n" +
      "                out.extend(a.y.iter().zip(&b.y));\n" +
      "                true\n" +
      "            }"
    // a record: an optional text's presence and length, a scalar and an optional child's presence, then the contents
    // of the text and of fixed bytes, which have no length to compare first
    val record = rust("n = { ? \"label\": text, \"body\": bytes .size 32, \"count\": uint, ? \"next\": n }\n")
    val agree =
      "        let agree = self.label.is_some() == other.label.is_some()" +
      " && self.label.as_ref().zip(other.label.as_ref()).is_none_or(|(v0, w0)| v0.len() == w0.len())" +
      " && self.count == other.count && self.next.is_some() == other.next.is_some()" +
      " && self.label == other.label && self.body == other.body;\n"
    expect(out.exists(_.contains(matched)), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(record.exists(_.contains(agree)), record.map(identity).fixtureAt("the record's")))
  }

  pureTest("Rust refuses a cycle its walks cannot keep a stack of, as typed refusals") {
    def refused(rule: String, why: ProfileRefusal) =
      Left(GenError.Unsupported(rule, UnsupportedFeature.OutsideProfile(ProfileRefusal.ForLanguage(Language.Rust, why))))
    expect
      .same(
        refused("t:a", ProfileRefusal.RecursionThroughSeveral(Vector(QName("t", "a"), QName("t", "b")))),
        rust("a = { ? \"b\": b }\nb = { ? \"a\": a }\n")
      )
      .and(
        expect.same(
          refused("t:a", ProfileRefusal.RecursionThroughSeveral(Vector(QName("t", "a"), QName("t", "b"), QName("t", "u")))),
          rust("a = { \"b\": b, \"u\": u, \"l\": [* a] }\nb = { ? \"a\": a }\nu = a / c\nc = { \"z\": uint }\n")
        )
      )
      .and(expect.same(refused("t:n", ProfileRefusal.RecursionWithoutLeaf(QName("t", "n"))), rust("n = { \"next\": n }\n")))
      .and(
        expect.same(
          refused("t:e", ProfileRefusal.RecursionWithoutLeaf(QName("t", "e"))),
          rust("e = a / b\na = { \"x\": e }\nb = { \"y\": e }\n")
        )
      )
  }

  pureTest("names that collide in one language are errors there") {
    val clash = gen("r = { \"aB\": uint, \"a_b\": uint }\n")
    expect(clash.swap.exists { case GenError.NameClash(_, _, _) => true; case _ => false }, "aB and a_b are both a_b in Rust")
  }

  pureTest("a union whose alternatives differ only in wire spelling is ambiguous once names are normalised") {
    val cddl = "r = a / b\na = { \"x-y\": uint }\nb = { \"x_y\": uint }\n"
    def ambiguous(e: Either[GenError, ?]) =
      e.swap.exists { case GenError.Unsupported(_, UnsupportedFeature.AmbiguousAlternatives(_)) => true; case _ => false }
    expect(ambiguous(gen(cddl)), "TypeScript tells alternatives apart by camelCase field names")
      .and(expect(ambiguous(Main.generate(Vector("t" -> cddl), "p")), "the profile is the same for Scala"))
  }

  pureTest("record fields that collide in any language's naming are rejected in every language") {
    // "AB" and "ab" stay apart in camelCase but are both `ab` in Rust
    val cddl = "r = { \"AB\": uint, \"ab\": uint }\n"
    def clash(e: Either[GenError, ?]) = e.swap.exists { case GenError.NameClash(_, _, _) => true; case _ => false }
    expect(clash(gen(cddl)), "SDKs").and(expect(clash(Main.generate(Vector("t" -> cddl), "p")), "Scala"))
  }

  test("a missing schema directory is an error, not an empty schema set (SdkMain would delete every model)") {
    val dir = java.nio.file.Paths.get("shared", "no-such-schemas")
    SdkSources.readSchemas(dir).attempt.map {
      case Left(f @ GenError.Failure(GenError.SchemaDirMissing(d, cause))) =>
        expect.same(dir.toString, d).and(expect(f.getCause eq cause, "the listing's failure is the cause"))
      case other => failure(s"expected a missing schema directory, got $other")
    }
  }

  private val tempDir: Resource[IO, Path] =
    Resource.make(IO.blocking(Files.createTempDirectory("dilf4s-schemas"))) { d =>
      IO.blocking(Files.deleteIfExists(d.resolve("schema.txt"))) >> IO.blocking(Files.delete(d))
    }

  test("an empty schema directory and a file are each their own refusal") {
    tempDir.use { d =>
      val file = d.resolve("schema.txt")
      for {
        empty   <- SdkSources.readSchemas(d).attempt
        _       <- IO.blocking(Files.writeString(file, "not a directory"))
        notADir <- SdkSources.readSchemas(file).attempt
      } yield
        expect
          .same(Left(GenError.Failure(GenError.NoSchemas(d.toString))), empty)
          .and(notADir match {
            case Left(f @ GenError.Failure(GenError.SchemaDirNotADirectory(p, cause))) =>
              expect.same(file.toString, p).and(expect(f.getCause eq cause, "the listing's failure is the cause"))
            case other => failure(s"expected a path that is not a directory, got $other")
          })
    }
  }

  pureTest("a listing failure is read by its own exception, which the refusal keeps") {
    val dir = java.nio.file.Paths.get("schemas")
    val missing = new java.nio.file.NoSuchFileException("schemas")
    val notADir = new java.nio.file.NotDirectoryException("schemas")
    val denied = new java.nio.file.AccessDeniedException("schemas")
    val other = new java.io.IOException("disk")
    expect
      .same(GenError.SchemaDirMissing("schemas", missing), SdkSources.schemaDirRefusal(dir, missing))
      .and(expect.same(GenError.SchemaDirNotADirectory("schemas", notADir), SdkSources.schemaDirRefusal(dir, notADir)))
      .and(expect.same(GenError.SchemaDirUnreadable("schemas", denied), SdkSources.schemaDirRefusal(dir, denied)))
      .and(expect.same(GenError.SchemaDirUnreadable("schemas", other), SdkSources.schemaDirRefusal(dir, other)))
      .and(expect(GenError.Failure(GenError.SchemaDirUnreadable("schemas", denied)).getCause eq denied, "the cause is kept"))
  }

  pureTest("a failure while iterating is read by the exception inside, and the refusal keeps the wrapper as thrown") {
    val dir = java.nio.file.Paths.get("schemas")
    val gone = new java.io.UncheckedIOException(new java.nio.file.NoSuchFileException("schemas"))
    val denied = new java.io.UncheckedIOException(new java.nio.file.AccessDeniedException("schemas"))
    expect
      .same(GenError.SchemaDirMissing("schemas", gone), SdkSources.schemaDirRefusal(dir, gone))
      .and(expect.same(GenError.SchemaDirUnreadable("schemas", denied), SdkSources.schemaDirRefusal(dir, denied)))
      .and(expect(GenError.Failure(GenError.SchemaDirUnreadable("schemas", denied)).getCause eq denied, "the wrapper is the cause"))
  }

  pureTest("enumeration wire values beyond CDDL int are rejected in every language") {
    val cddl = "e = &(small: 1, large: 18446744073709551616)\n"
    expect(outside(gen(cddl)), "SDKs")
      .and(expect(outside(Main.generate(Vector("t" -> cddl), "p")), "Scala"))
      .and(expect(gen("e = &(low: -18446744073709551616, high: 18446744073709551615)\n").isRight, "the int range itself is fine"))
  }

  pureTest("generated names that collide or are reserved in any namespace are generator errors") {
    expect
      .same(Left(GenError.NameClash("t", "AB", Vector("AB", "ab"))), gen("ab = uint\nAB = text\n"))
      .and(expect.same(Left(GenError.ReservedName("t", Language.Rust, "String")), gen("string = uint\nr = { \"s\": text }\n")))
      .and(expect.same(Left(GenError.ReservedName("t", Language.Rust, "Self")), gen("self = { \"x\": uint }\n")))
      .and(expect.same(Left(GenError.ReservedName("t", Language.Rust, "Result")), gen("result = { \"x\": uint }\n")))
      .and(expect.same(Left(GenError.ReservedName("type", Language.Rust, "type")), SdkSources.generate(Vector("type" -> "r = uint\n"))))
      .and(
        expect.same(
          Left(GenError.ReservedName("t", Language.TypeScript, "ReadonlyMap")),
          gen("readonly-map = { \"x\": { * text => uint } }\n")
        )
      )
  }

  private def models(module: String, cddl: String): Either[GenError, Map[QName, ModelRule]] =
    CddlParser
      .parse(cddl)
      .leftMap(GenError.Parse(module, _))
      .flatMap(f => new Profile(Schema.build(Vector(module -> Vector(f)))).module(module))
      .map(_.toMap)

  private def rust(cddl: String, module: String = "t"): Either[GenError, String] =
    models(module, cddl).flatMap(new RustEmitter(_).module(module))

  private def typescript(cddl: String, module: String = "t"): Either[GenError, String] =
    models(module, cddl).flatMap(new TsEmitter(_).module(module))

  private def go(cddl: String, module: String): Either[GenError, String] =
    models(module, cddl).flatMap(new GoEmitter(_).module(module).map(_._2))

  private def python(cddl: String, module: String): Either[GenError, Vector[(String, String)]] =
    models(module, cddl).flatMap(new PythonEmitter(_).files)

  /** A family `x-error` of module `x-errors` whose kind `A` holds field `n` of type `field`, beside `rest`. */
  private def xFamily(field: String, rest: String = ""): String =
    s"x-error-kind = \"A\" / \"B\"\nx-error = { \"kind\": \"A\", \"n\": $field // \"kind\": \"B\" }\n$rest"

  private def xRefusal(rule: String, reason: ProfileRefusal): Either[GenError, Unit] =
    Left(GenError.Unsupported(s"x-errors:$rule", UnsupportedFeature.OutsideProfile(reason)))

  /**
   * `cddl` (module `x-errors`) refused as `expected` by Scala's models and every SDK's together, and by Rust's, Go's and
   * Python's emitter.
   */
  private def refusedEverywhere(cddl: String, expected: Either[GenError, Unit]): weaver.Expectations =
    expect
      .same(expected, Main.generate(Vector("x-errors" -> cddl), "p").map(_ => ()))
      .and(expect.same(expected, SdkSources.generate(Vector("x-errors" -> cddl)).map(_ => ())))
      .and(expect.same(expected, rust(cddl, "x-errors").map(_ => ())))
      .and(expect.same(expected, go(cddl, "x-errors").map(_ => ())))
      .and(expect.same(expected, python(cddl, "x-errors").map(_ => ())))

  // Codex's L5a round 9 found field types Python's own CDDL reader typed by their first token, which the shared profile
  // refuses; the Python modules now come from the profile, so each is refused, exactly, in every SDK
  pureTest("each field type Python's former reader accepted is refused in Scala and every SDK, Python's as Rust's and Go's") {
    def position(t: RT) = xRefusal("x-error", ProfileRefusal.FieldTypeInPosition(t))
    val uint = RT.Prim(PrimKind.Uint)
    val family = "y-error-kind = \"C\" / \"D\"\ny-error = { \"kind\": \"C\" // \"kind\": \"D\" }\n"
    val cases = Vector(
      xFamily("uint / tstr .size -1") ->
      position(RT.Choice(Vector(uint, RT.Unsupported(UnsupportedFeature.SizeBound(Ast.Ty.Literal(Ast.Lit.IntL(-1))))))),
      // one past the codec ceiling, 2^31 - 9: no SDK's codec holds the bound (conformance.md section 6)
      xFamily("uint / tstr .size 2147483640") ->
      position(RT.Choice(Vector(uint, RT.Unsupported(UnsupportedFeature.SizeBound(Ast.Ty.Literal(Ast.Lit.IntL(2147483640))))))),
      xFamily("uint / bool .regexp \"0|[1-9][0-9]*\"") ->
      position(RT.Choice(Vector(uint, RT.Unsupported(UnsupportedFeature.Control(Ast.Control.Regexp))))),
      xFamily("uint / bool")      -> position(RT.Choice(Vector(uint, RT.Prim(PrimKind.Bool)))),
      xFamily("int .le 5")        -> position(RT.Unsupported(UnsupportedFeature.Control(Ast.Control.Compare(Ast.Comparison.LessOrEqual)))),
      xFamily("nint .le 5")       -> position(RT.Unsupported(UnsupportedFeature.Control(Ast.Control.Compare(Ast.Comparison.LessOrEqual)))),
      xFamily("uint .cbor uint")  -> position(RT.Unsupported(UnsupportedFeature.Control(Ast.Control.Cbor))),
      xFamily("uint .size \"x\"") -> position(RT.Unsupported(UnsupportedFeature.UnsignedSize(Ast.Ty.Literal(Ast.Lit.TextL("x"))))),
      xFamily("bytes")            -> xRefusal("x-error", ProfileRefusal.ErrorField(FieldType.Bytes)),
      xFamily("al", "al = y-error\n" + family) -> xRefusal("al", ProfileRefusal.ErrorFamilyInField(QName("x-errors", "y-error"))),
      xFamily("lit", "lit = \"only\"\n")       -> xRefusal("x-error", ProfileRefusal.ErrorField(FieldType.LitText("only")))
    )
    // a map default whose arrow has no value is no CDDL: the shared parser refuses it, where the reader typed a tuple
    val unparsed = xFamily("names", "names = [0*2 name]\nname = (text .default {text =>}) .regexp \"0|[1-9][0-9]*\"\n")
    // the parser's own failure, its cause retained whole: where it failed, and what it expected there
    val failure = CddlParser.parse(unparsed).swap.toOption
    def parse(e: Either[GenError, ?]) = e.swap.toOption.collect { case GenError.Parse(m, f) => (m, f) }
    cases.foldMap { case (cddl, expected) => refusedEverywhere(cddl, expected) }
      .and(expect.same(11, cases.size))
      .and(
        expect.same(
          Some((4, 31, "}) .regexp \"0|[1-9][0-9]*\"", unparsed.indexOf("}) .regexp"))),
          failure.map(f => (f.line, f.column, f.near, f.cause.failedAtOffset))
        )
      )
      .and(expect.same(failure.map("x-errors" -> _), parse(SdkSources.generate(Vector("x-errors" -> unparsed)))))
      .and(expect.same(failure.map("x-errors" -> _), parse(Main.generate(Vector("x-errors" -> unparsed), "p"))))
  }

  // a size's largest end is the encoding ceiling, 2^31 - 9 (limits.cddl): a sized pattern there, behind an alias and an
  // array, is typed in every SDK; one past it is refused in every SDK
  pureTest("a size ends at 2^31 - 9 in every SDK: a pattern sized there is a field, one past it is refused") {
    val pattern = (end: String) => xFamily("names", s"names = [0*2 name]\nname = (text .size (0..$end)) .regexp \"0|[1-9][0-9]*\"\n")
    val sized = (end: String) => xFamily("names", s"names = [0*2 name]\nname = tstr .size (0..$end)\n")
    val past = Ast.Ty.Range(Ast.Ty.Literal(Ast.Lit.IntL(0)), Ast.Ty.Literal(Ast.Lit.IntL(BigInt(2147483640))), true)
    val largest = SdkSources.generate(Vector("x-errors" -> pattern("0x7ffffff7")))
    expect(largest.exists(_.python.toMap.get("x.py").exists(_.contains("    n: tuple[str, ...]\n"))), largest.map(_ => ()).toString)
      .and(expect.same(Right(()), Main.generate(Vector("x-errors" -> pattern("0x7ffffff7")), "p").map(_ => ())))
      // a pattern on a size that is no size is no pattern: the enclosing control is what is refused
      .and(
        refusedEverywhere(
          pattern("0x7ffffff8"),
          xRefusal("name", ProfileRefusal.FieldTypeInPosition(RT.Unsupported(UnsupportedFeature.Control(Ast.Control.Regexp))))
        )
      )
      .and(
        refusedEverywhere(
          sized("0x7ffffff8"),
          xRefusal("name", ProfileRefusal.FieldTypeInPosition(RT.Unsupported(UnsupportedFeature.SizeBound(past))))
        )
      )
  }

  // an array's occurrence is a size too: its bounds are read whole, never narrowed first, so a bound past 32 bits does
  // not wrap into one; past the ceiling, or a least count over the greatest, it is refused in every SDK
  pureTest("an array occurrence is a size: up to 2^31 - 9 in every SDK, anything else refused, never wrapped") {
    val array = (occ: String) => xFamily("names", s"names = [$occ uint]\n")
    val occurrence = (min: BigInt, max: Option[BigInt]) => xRefusal("names", ProfileRefusal.ArrayOccurrence(Ast.Occ(min, max)))
    val ceiling = BigInt(2147483639)
    expect(SdkSources.generate(Vector("x-errors" -> array("0*2147483639"))).isRight, "the ceiling")
      .and(refusedEverywhere(array("0*2147483640"), occurrence(0, Some(ceiling + 1))))
      .and(refusedEverywhere(array("0*4294967296"), occurrence(0, Some(BigInt(1) << 32))))
      .and(refusedEverywhere(array("2147483640*"), occurrence(ceiling + 1, None)))
      .and(refusedEverywhere(array("2*1"), occurrence(2, Some(1))))
  }

  // the Python reader's own refusal tests, now the profile's: each case's exact refusal, the same in every SDK
  pureTest("a family the profile refuses is refused, exactly, in Scala and every SDK") {
    val two = "x-error-kind = \"A\" / \"B\"\n"
    def kindLed(a: String, kinds: String = two) = s"x-error = { $a // \"kind\": \"B\" }\n$kinds"
    val kindRule = QName("x-errors", "x-error-kind")
    val kind = (occ: Ast.Occ, t: RT) => REntry(occ, None, Some(RKey.TextKey("kind")), t)
    val uint = REntry(Ast.Occ.Once, None, Some(RKey.TextKey("n")), RT.Prim(PrimKind.Uint))
    val text = xRefusal("x-error", ProfileRefusal.FreeTextInError("A", "n"))
    val singleton = "w = { \"kind\": \"Only\" }\nw-kind = \"Only\"\nx-b = \"B\"\n"
    Vector(
      xFamily("nothing") -> Left(GenError.UnresolvedName("x-errors", "nothing")),
      xFamily("pair", "pair = uint / bool\n") ->
      xRefusal("pair", ProfileRefusal.InlineChoice(Vector(RT.Prim(PrimKind.Uint), RT.Prim(PrimKind.Bool)))),
      kindLed("\"kind\": \"A\"", "x-error-kind = \"B\" / \"A\"\n") ->
      xRefusal("x-error", ProfileRefusal.ErrorKindOrder(kindRule, Vector("A", "B"), Some(Vector("B", "A")))),
      kindLed("\"kind\": \"A\"", "") -> xRefusal("x-error", ProfileRefusal.ErrorKindOrder(kindRule, Vector("A", "B"), None)),
      "x-error = { ? \"kind\": \"A\", \"n\": uint }\nx-error-kind = \"A\"\n" ->
      xRefusal("x-error", ProfileRefusal.ErrorKindField(Vector(kind(Ast.Occ.Optional, RT.LitText("A")), uint))),
      kindLed("\"kind\": \"A\", \"kind\": \"A\"") ->
      xRefusal("x-error", ProfileRefusal.ErrorKindField(Vector.fill(2)(kind(Ast.Occ.Once, RT.LitText("A"))))),
      kindLed("\"kind\": tstr") -> xRefusal("x-error", ProfileRefusal.ErrorKindField(Vector(kind(Ast.Occ.Once, RT.Prim(PrimKind.Text))))),
      kindLed("\"kind\": \"a\"", "x-error-kind = \"a\" / \"B\"\n")       -> xRefusal("x-error", ProfileRefusal.InvalidErrorKind("a")),
      xFamily("text")                                                    -> text,
      xFamily("tstr .size (1..8)")                                       -> text,
      xFamily("names", "names = [0*2 name]\nname = text .size (1..8)\n") -> text,
      xFamily("names", "names = [0*2 name]\nname = text ; .regexp appears only in this comment\n") -> text,
      xFamily("names", "names = [0*2 name]\nname = text .regexp \"[a-z]+\"\n") -> xRefusal(
        "name",
        ProfileRefusal.UnsupportedPattern("[a-z]+")
      ),
      xFamily("tstr .size \"bogus\"") ->
      Left(GenError.Unsupported("x-errors:x-error", UnsupportedFeature.NonLiteralBound(Ast.Ty.Literal(Ast.Lit.TextL("bogus"))))),
      xFamily("tstr .size (8..1)") ->
      xRefusal(
        "x-error",
        ProfileRefusal.FieldTypeInPosition(
          RT.Unsupported(UnsupportedFeature.SizeBound(Ast.Ty.Range(Ast.Ty.Literal(Ast.Lit.IntL(8)), Ast.Ty.Literal(Ast.Lit.IntL(1)), true)))
        )
      ),
      xFamily("a", "a = b\nb = a\n") -> xRefusal("x-error", ProfileRefusal.AliasCycle(QName("x-errors", "a"))),
      // a family of one's kind rule is no named text, so no other family's kinds name it
      (singleton + "x-error = { \"kind\": \"Only\" // \"kind\": \"B\" }\nx-error-kind = w-kind / x-b\n") ->
      xRefusal("x-error-kind", ProfileRefusal.MixedTextAlternatives),
      "x-error = { \"kind\": \"A\" // \"kind\": \"B\" }\nx-error-kind = \"A\" / x-b\nx-b = \"B\"\n" ->
      xRefusal("x-error-kind", ProfileRefusal.MixedTextAlternatives)
    ).foldMap { case (cddl, expected) => refusedEverywhere(cddl, expected) }
  }

  pureTest("Rust: a name Rust keeps for itself is a ReservedName in Rust, not a clash with the other variants") {
    val okVariant = Left(GenError.ReservedName("t:r", Language.Rust, "Ok"))
    val okCase = Left(GenError.ReservedName("t:e", Language.Rust, "Ok"))
    expect
      .same(okVariant, rust("r = \"ok\" / \"malformed\" / \"rejected\"\n"))
      .and(expect.same(okCase, rust("e = &(ok: 1, rejected: 2)\n")))
      .and(expect.same(Left(GenError.ReservedName("t", Language.Rust, "Result")), rust("result = { \"x\": uint }\n")))
      .and(expect.same(Left(GenError.ReservedName("t", Language.Rust, "Vec")), rust("vec = { \"x\": uint }\n")))
      .and(expect.same(Left(GenError.ReservedName("type", Language.Rust, "type")), rust("r = uint\n", "type")))
      .and(expect.same(Left(GenError.ReservedName("c", Language.Rust, "c")), rust("r = uint\n", "c")))
      .and(expect(typescript("r = \"ok\" / \"malformed\" / \"rejected\"\n").isRight, "TypeScript reserves no text variant"))
      .and(expect(typescript("e = &(ok: 1, rejected: 2)\n").isRight, "nor an enumeration label"))
      .and(
        expect(
          okVariant.value.message == "in t:r the generated name `Ok` is reserved in Rust",
          s"the message names the language and only the reserved name: ${okVariant.value.message}"
        )
      )
  }

  pureTest("Rust: a clash lists only the rules that collide") {
    val byHand = Map(
      QName("t", "r") -> ModelRule.Record(
        Vector(
          ProfileField("aB", false, FieldType.Uint),
          ProfileField("a_b", false, FieldType.Uint),
          ProfileField("c", false, FieldType.Uint)
        )
      )
    )
    expect
      .same(Left(GenError.NameClash("t", "AB", Vector("AB", "ab"))), rust("ab = uint\nAB = text\nzz = uint\n"))
      .and(expect.same(Left(GenError.NameClash("t", "AB", Vector("a-b", "a_b"))), rust("a-b = uint\na_b = text\nzz = uint\n")))
      .and(
        expect.same(
          Left(GenError.NameClash("t:r", "A", Vector("a", "\"a\""))),
          rust("r = a / \"a\" / \"other\"\na = { \"x\": uint }\n")
        )
      )
      .and(expect.same(Left(GenError.NameClash("t:r", "a_b", Vector("aB", "a_b"))), new RustEmitter(byHand).module("t")))
  }

  pureTest("TypeScript: a name TypeScript keeps for itself is a ReservedName in TypeScript") {
    expect
      .same(
        Left(GenError.ReservedName("t", Language.TypeScript, "ReadonlyMap")),
        typescript("readonly-map = { \"x\": { * text => uint } }\n")
      )
      .and(expect.same(Left(GenError.ReservedName("class", Language.TypeScript, "class")), typescript("r = uint\n", "class")))
      .and(expect.same(Left(GenError.ReservedName("c", Language.TypeScript, "c")), typescript("r = uint\n", "c")))
      .and(expect(rust("readonly-map = { \"x\": { * text => uint } }\n").isRight, "Rust does not reserve ReadonlyMap"))
      .and(expect(rust("r = uint\n", "class").isRight, "nor a module named class"))
  }

  pureTest("TypeScript: a record lists its fields in schema order; a union its alternatives, then its texts") {
    val out = typescript("r = { \"b\": uint, ? \"a\": text }\nu = r / \"x\" / \"y\"\n")
    val record = "export const R: c.Codec<R> = c.record<R>({\n  b: c.required(\"b\", c.uint),\n  a: c.optional(\"a\", c.text),\n});"
    val union =
      "c.union<U>(\"U\", [\n  c.alternative(c.defer(() => R), [[\"b\"], [\"a\", \"b\"]], [[\"b\"], [\"a\", \"b\"]]),\n], [\"x\", \"y\"]);"
    expect(out.exists(_.contains(record)), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains(union)), out.map(identity).fixtureAt("the generated sources")))
  }

  pureTest("TypeScript: a clash lists only the rules that collide") {
    val byHand = Map(
      QName("t", "r") -> ModelRule.Record(
        Vector(
          ProfileField("aB", false, FieldType.Uint),
          ProfileField("a_b", false, FieldType.Uint),
          ProfileField("c", false, FieldType.Uint)
        )
      )
    )
    expect
      .same(Left(GenError.NameClash("t", "AB", Vector("a-b", "a_b"))), typescript("a-b = uint\na_b = text\nzz = uint\n"))
      .and(expect.same(Left(GenError.NameClash("t:r", "aB", Vector("aB", "a_b"))), new TsEmitter(byHand).module("t")))
  }

  pureTest("a module written over a language's module list is a ReservedName; two modules on one file are a NameClash") {
    expect
      .same(Left(GenError.ReservedName("index", Language.TypeScript, "index.ts")), SdkSources.generate(Vector("index" -> "r = uint\n")))
      .and(
        expect.same(
          Left(GenError.NameClash("generated files", "a_b.rs", Vector("a-b", "a_b"))),
          SdkSources.generate(Vector("a-b" -> "r = uint\n", "a_b" -> "s = uint\n"))
        )
      )
  }

  pureTest("Scala and the shared profile: a clash lists only the rules or keys that collide") {
    expect
      .same(
        Left(GenError.NameClash("t", "AB", Vector("a-b", "a_b"))),
        Main.generate(Vector("t" -> "a-b = uint\na_b = text\nzz = uint\n"), "p")
      )
      .and(
        expect.same(
          Left(GenError.NameClash("t:r", "aB", Vector("aB", "a_b"))),
          Main.generate(Vector("t" -> "r = { \"aB\": uint, \"a_b\": uint, \"c\": uint }\n"), "p")
        )
      )
  }

  pureTest("names with no valid identifier form are generator errors, not uncompilable output") {
    def failed(e: Either[GenError, ?]) = e.isLeft
    expect(failed(gen("r = \"self\" / \"other\"\n")), "a text alternative would be the variant Self")
      .and(expect(failed(gen("e = &(self: 1, other: 2)\n")), "an enumeration label would be the variant Self"))
      .and(expect(failed(gen("r = \"1x\" / \"other\"\n")), "a variant cannot start with a digit"))
      .and(expect(failed(gen("r = { \"1x\": uint }\n")), "nor a field"))
      .and(expect(failed(Main.generate(Vector("t" -> "r = { \"1x\": uint }\n"), "p")), "in any language"))
  }

  pureTest("modules whose output files would collide are generator errors, not overwritten files") {
    expect(SdkSources.generate(Vector("index" -> "r = uint\n")).isLeft, "index.ts is the barrel")
      .and(expect(SdkSources.generate(Vector("mod" -> "r = uint\n")).isLeft, "mod.rs is the module list"))
      .and(expect(SdkSources.generate(Vector("a-b" -> "r = uint\n", "a_b" -> "s = uint\n")).isLeft, "a-b and a_b are both a_b"))
  }

  pureTest("field names that are not usable in every language are generator errors") {
    expect(gen("r = { \"_\": uint }\n").isLeft, "_ is not a field name in Rust or Scala")
      .and(expect(gen("empty = {}\nnamed = { \"toString\": text }\nu = empty / named\n").isLeft, "toString is every object's"))
  }

  pureTest("Rust imports what the types use, not what names contain") {
    val out = gen("byte-string = bytes\n").map(_.rust.toMap.getOrElse("t.rs", ""))
    expect(
      out.exists(s => !s.contains("use alloc::string::String;") && s.contains("use alloc::vec::Vec;")),
      out.map(identity).fixtureAt("the generated sources")
    )
  }

  pureTest("keywords become raw identifiers in Rust") {
    val out = gen("r = { \"type\": uint, \"self\": uint }\n").map(_.rust.toMap.getOrElse("t.rs", ""))
    expect(
      out.exists(s => s.contains("pub r#type: u64,") && s.contains("pub self_: u64,")),
      out.map(identity).fixtureAt("the generated sources")
    )
  }

  private val constants = "max-depth = 256\nmax-weight = 9223372036854775807\nmax-uint = 18446744073709551615\n"

  pureTest("a uint rule is a constant in every language, with nothing imported") {
    val out = gen(constants)
    val rust = out.map(_.rust.toMap.getOrElse("t.rs", ""))
    val ts = out.map(_.typescript.toMap.getOrElse("t.ts", ""))
    val scala = Main.generate(Vector("t" -> constants), "p").map(_.foldMap(_._2))
    expect(rust.exists(_.contains("pub const MAX_DEPTH: u64 = 256;")), rust.map(identity).fixtureAt("the generated sources"))
      .and(expect(rust.exists(_.contains("pub const MAX_UINT: u64 = 18_446_744_073_709_551_615;")), "a uint fits u64"))
      .and(
        expect(
          rust.exists(_.contains("pub mod as_usize {\n    /// [`super::MAX_DEPTH`] as a `usize`.\n    pub const MAX_DEPTH: usize = 256;")),
          "narrowed"
        )
      )
      .and(expect(rust.exists(_.contains("    pub const MAX_DEPTH: u16 = 256;")), "a u16"))
      .and(expect(rust.exists(s => !s.contains("MAX_WEIGHT: u32") && !s.contains("MAX_WEIGHT: usize")), "only where it fits"))
      .and(expect(rust.exists(s => !s.contains("use ")), "a constants module imports nothing"))
      .and(expect(ts.exists(_.contains("export const MAX_DEPTH = 256;")), ts.map(identity).fixtureAt("the generated sources")))
      .and(expect(ts.exists(_.contains("export const MAX_WEIGHT = 9223372036854775807n;")), "past 2^53 - 1, a bigint"))
      .and(expect(ts.exists(s => !s.contains("import ")), "a constants module imports nothing"))
      .and(expect(scala.exists(_.contains("final val MaxDepth = 256\n")), scala.map(identity).fixtureAt("the generated sources")))
      .and(expect(scala.exists(_.contains("final val MaxWeight = 9223372036854775807L\n")), "a Long"))
      .and(expect(scala.exists(_.contains("val MaxUint: BigInt = BigInt(\"18446744073709551615\")")), "past Long, a BigInt"))
      .and(expect(scala.exists(s => !s.contains("import ")), "a constants module imports nothing"))
  }

  pureTest("Rust: a choice of text literals lists every alternative in ALL, and each its index; a choice with records lists its texts") {
    val out = gen("kind = \"a\" / \"b-c\"\nr = { \"x\": uint }\nmixed = r / \"d\"\nrecords = r\n").map(_.rust.toMap.getOrElse("t.rs", ""))
    expect(out.exists(_.contains("pub const ALL: [Self; 2] = [Self::A, Self::BC];")), out.map(identity).fixtureAt("the generated sources"))
      .and(
        expect(
          out.exists(
            _.contains(
              "    /// This alternative's position in [`Self::ALL`].\n    pub const fn index(self) -> usize {\n        match self {\n" +
              "            Self::A => 0,\n            Self::BC => 1,\n        }\n    }\n}"
            )
          ),
          "each text's position in ALL"
        )
      )
      .and(expect(out.exists(_.contains("pub const TEXTS: [Self; 1] = [Self::D];")), "the texts beside a record"))
      .and(expect(out.exists(s => !s.contains("pub const ALL: [Self; 1]")), "no ALL for a choice with a record"))
      .and(expect(out.exists(s => s.split("pub const fn index").length == 2), "and no index beside a record"))
  }

  pureTest("a constant bounds a range or a size, and is never a field's type") {
    val bounded = gen("max-n = 1024\nr = { \"n\": 0..max-n, \"b\": bytes .size (0..max-n) }\n").map(_.rust.toMap.getOrElse("t.rs", ""))
    expect(bounded.exists(_.contains("c::U32In { lo: 0, hi: 1024 }")), bounded.map(identity).fixtureAt("the generated sources"))
      .and(expect(bounded.exists(_.contains("c::SizedBytes { lo: 0, hi: Some(1024) }")), "a size bound"))
      .and(expect(outside(gen("max-n = 1024\nr = { \"n\": max-n }\n")), "a constant as a field type"))
      .and(expect(outside(gen("max-n = 1024\nr = [* max-n]\n")), "a constant as an element type"))
      .and(expect(outside(Main.generate(Vector("t" -> "max-n = 1024\nr = { \"n\": max-n }\n"), "p")), "and in Scala"))
      .and(expect(outside(gen("min-n = -1\n")), "a negative constant"))
  }

  private val family =
    "e-kind = \"Bad\" / \"Gone\" / \"Hit\"\n" +
    "e = { \"kind\": \"Bad\", \"what\": text .regexp \"([0-9a-f]{2})*\", ? \"count\": uint .le 10 // \"kind\": \"Gone\" // \"kind\": \"Hit\", \"r\": refusal }\n" +
    "refusal = \"a\" / \"b\"\n" +
    "outcome = \"fine\" / e-kind\n"

  pureTest("an error family is a sealed trait, an enum with kind(), and a union on kind, each with its codec") {
    val out = gen(family)
    val rust = out.map(_.rust.toMap.getOrElse("t.rs", ""))
    val ts = out.map(_.typescript.toMap.getOrElse("t.ts", ""))
    val scala = Main.generate(Vector("t" -> family), "p").map(_.foldMap(_._2))
    // G2: free text in a family is refused in every language, by the family, kind and field holding it
    val textual = Vector("t" -> family.replace("\"what\": text .regexp \"([0-9a-f]{2})*\"", "\"what\": text"))
    val refused = Left(GenError.Unsupported("t:e", UnsupportedFeature.OutsideProfile(ProfileRefusal.FreeTextInError("Bad", "what"))))
    expect
      .same(refused, Main.generate(textual, "p").map(_ => ()))
      .and(expect.same(refused, SdkSources.generate(textual).map(_ => ())))
      .and(
        expect(
          scala.exists(_.contains("sealed trait E extends Product with Serializable {")),
          scala.map(identity).fixtureAt("the generated sources")
        )
      )
      .and(
        expect(
          scala.exists(_.contains("final case class Bad(what: String, count: Option[Int]) extends E {\n    def kind: EKind = EKind.Bad")),
          "a kind with fields"
        )
      )
      .and(expect(scala.exists(_.contains("case object Gone extends E {")), "a kind without fields"))
      .and(
        expect(
          scala.exists(
            _.contains(
              "  private lazy val field_Bad_what: Codec[String] = Codec.matching(xyz.kd5ujc.core.canonical.TextPattern.Hex)\n" +
              "  private lazy val field_Bad_count: Codec[Int] = Codec.intIn(0, 10)\n" +
              "  private lazy val field_Hit_r: Codec[p.t.Refusal] = Codec.defer(p.t.Refusal.codec)\n" +
              "  lazy val codec: Codec[E] = Codec.leveled(\n    (value, level) =>\n      value match {\n        case a: E.Bad =>\n" +
              "          Codec.record(level)(inner => List(\n" +
              "            Codec.field(\"kind\", Codec.text, \"Bad\", inner),\n" +
              "            Codec.field(\"what\", field_Bad_what, a.what, inner),\n" +
              "            Codec.optionalField(\"count\", field_Bad_count, a.count, inner)\n          ))\n        case E.Gone =>\n" +
              "          Codec.record(level)(inner => List(\n            Codec.field(\"kind\", Codec.text, \"Gone\", inner)\n          ))"
            )
          ),
          "the Scala encoder: each built field codec built once by the companion, then the kind, then the fields"
        )
      )
      .and(
        expect(
          scala.exists(
            _.contains(
              "    xyz.kd5ujc.core.canonical.CanonicalDecoder.family[E](\n" +
              "      \"Bad\" -> xyz.kd5ujc.core.canonical.CanonicalDecoder.record[E](Set(\"kind\", \"what\", \"count\")) { fields$ =>"
            )
          ),
          "the Scala decoder, by kind"
        )
      )
      .and(expect(scala.exists(_.contains("  given xyz.kd5ujc.core.canonical.Canonical[E] = codec.canonical")), "Scala givens"))
      .and(expect(rust.exists(_.contains("pub enum E {")), rust.map(identity).fixtureAt("the generated sources")))
      .and(
        expect(
          rust.exists(
            _.contains(
              "    Bad {\n        /// Its `what`.\n        what: String,\n        /// Its `count`.\n        count: Option<u32>,\n    },"
            )
          ),
          "struct variants"
        )
      )
      .and(expect(rust.exists(_.contains("Self::Gone => EKind::Gone,")), "kind()"))
      .and(
        expect(rust.exists(_.contains("Self::Bad { what: a0, count: a1 } => write!(f, \"Bad (what: {a0}, count: {a1:?})\"),")), "Display")
      )
      .and(expect(rust.exists(_.contains("Self::Hit { r: a0 } => write!(f, \"Hit (r: {a0})\"),")), "a kind field renders its wire text"))
      .and(expect(rust.exists(_.contains("impl core::error::Error for E {}")), "Error"))
      .and(
        expect(
          rust.exists(
            _.contains(
              "            Self::Bad { what: a0, count: a1 } => inner.record([\n" +
              "                c::field(\"kind\", &c::LiteralText(\"Bad\"), &(), inner)?,\n" +
              "                c::field(\"what\", &c::Matching(c::TextPattern::Hex), a0, inner)?,\n" +
              "                c::optional_field(\"count\", &c::U32In { lo: 0, hi: 10 }, a1.as_ref(), inner)?,\n            ]),"
            )
          ),
          "the Rust encoder: the kind, then the fields"
        )
      )
      .and(
        expect(
          rust.exists(
            _.contains(
              "        match c::kind_of(value, &[\"Bad\", \"Gone\", \"Hit\"])? {\n            0 => {\n" +
              "                let fields = c::Fields::of(value, &[\"kind\", \"what\", \"count\"])?;\n"
            )
          ),
          "the Rust decoder, by kind"
        )
      )
      .and(
        expect(rust.exists(_.contains("            1 => c::Fields::of(value, &[\"kind\"]).map(|_| Self::Gone),")), "a kind without fields")
      )
      .and(
        expect(
          rust.exists(_.contains("            _ => {\n                let fields = c::Fields::of(value, &[\"kind\", \"r\"])?;")),
          "the last kind"
        )
      )
      .and(
        expect(
          ts.exists(_.contains("  | { readonly kind: \"Bad\"; readonly what: string; readonly count?: number }")),
          ts.map(identity).fixtureAt("the generated sources")
        )
      )
      .and(expect(ts.exists(_.contains("  | { readonly kind: \"Gone\" }")), "a kind without fields"))
      .and(
        expect(
          ts.exists(
            _.contains(
              "export const E: c.Codec<E> = c.family<E>(\"E\", {\n" +
              "  Bad: c.record<Extract<E, { readonly kind: \"Bad\" }>>({ kind: c.required(\"kind\", c.literalText(\"Bad\")), " +
              "what: c.required(\"what\", c.matching(\"([0-9a-f]{2})*\")), count: c.optional(\"count\", c.safeInteger(0n, 10n)) }),\n" +
              "  Gone: c.record<Extract<E, { readonly kind: \"Gone\" }>>({ kind: c.required(\"kind\", c.literalText(\"Gone\")) }),\n"
            )
          ),
          "the TypeScript codec: a record per kind, an integer a safe number"
        )
      )
  }

  pureTest("Rust decodes a choice by the selector's index, its last alternative the default, and an enumeration by G3's typed reason") {
    val rust = gen("u = r / \"x\" / \"y\"\nr = { \"n\": uint }\nn = &(a: 1, b: 2)\nop = op-not / op-eq\nop-not = \"!\"\nop-eq = \"==\"\n")
      .map(_.rust.toMap.getOrElse("t.rs", ""))
    expect(
      rust.exists(
        _.contains(
          "        match c::select_alternative(value, &[(&[\"n\"], &[\"n\"])], &[\"x\", \"y\"])? {\n" +
          "            0 => <R as c::Model>::from_value(value).map(Self::R),\n" +
          "            1 => Ok(Self::X),\n            _ => Ok(Self::Y),\n        }"
        )
      ),
      rust.map(identity).fixtureAt("the generated sources")
    )
      .and(
        expect(
          rust.exists(
            _.contains(
              "        Ok(match c::enum_case(value, &[1, 2], \"N\")? {\n            0 => Self::A,\n            _ => Self::B,\n        })"
            )
          ),
          "G3: an integer of any width that is no case, by the selector's index; no text built at the site"
        )
      )
      .and(
        expect(
          rust.exists(
            _.contains(
              "        Ok(match c::select_alternative(value, &[], &[\"!\", \"==\"])? {\n            0 => Self::Not,\n            _ => Self::Eq,\n        })"
            )
          ),
          "named texts"
        )
      )
      .and(expect(rust.exists(s => !s.contains("unknown_alternative") && !s.contains("c::Alternative")), "no unreachable arm"))
  }

  pureTest("a choice naming a choice of texts takes its texts, and is typed by it") {
    val out = gen(family)
    val rust = out.map(_.rust.toMap.getOrElse("t.rs", ""))
    val ts = out.map(_.typescript.toMap.getOrElse("t.ts", ""))
    val scala = Main.generate(Vector("t" -> family), "p").map(_.foldMap(_._2))
    expect(rust.exists(_.contains("    /// A [`EKind`].\n    EKind(EKind),")), rust.map(identity).fixtureAt("the generated sources"))
      .and(
        expect(
          rust.exists(_.contains("            2 => Ok(Self::EKind(EKind::Gone)),\n            _ => Ok(Self::EKind(EKind::Hit)),")),
          "its texts select it"
        )
      )
      .and(
        expect(
          rust.exists(
            _.contains(
              "pub const ALL: [Self; 4] = [Self::Fine, Self::EKind(EKind::Bad), Self::EKind(EKind::Gone), Self::EKind(EKind::Hit)];"
            )
          ),
          "ALL"
        )
      )
      .and(expect(ts.exists(_.contains("export type Outcome = \"fine\" | EKind;")), ts.map(identity).fixtureAt("the generated sources")))
      .and(
        expect(
          scala.exists(_.contains("type Outcome = p.t.EKind | Outcome.Literal")),
          scala.map(identity).fixtureAt("the generated sources")
        )
      )
      .and(
        expect(
          scala.exists(_.contains("val values: Vector[Outcome] = Vector(Outcome.Fine, p.t.EKind.Bad, p.t.EKind.Gone, p.t.EKind.Hit)")),
          "values"
        )
      )
      .and(expect(outside(gen("k = \"a\" / \"b\"\nr = \"a\" / k\n")), "a text twice"))
  }

  private val previewed =
    "e-kind = \"Unknown\" / \"Gone\"\n" +
    "e = { \"kind\": \"Unknown\", \"name\": preview, ? \"alias\": preview // \"kind\": \"Gone\" }\n" +
    "preview = { \"head\": text, \"length\": uint .le 9007199254740991 }\n"

  pureTest("an error's preview field is each SDK's Preview, and the rule preview is not generated") {
    val out = gen(previewed)
    val rust = out.map(_.rust.toMap.getOrElse("t.rs", ""))
    val ts = out.map(_.typescript.toMap.getOrElse("t.ts", ""))
    val scala = Main.generate(Vector("t" -> previewed), "p").map(_.foldMap(_._2))
    expect(
      scala.exists(
        _.contains("final case class Unknown(name: xyz.kd5ujc.core.canonical.Preview, alias: Option[xyz.kd5ujc.core.canonical.Preview])")
      ),
      scala.map(identity).fixtureAt("the generated sources")
    )
      .and(expect(scala.exists(s => !s.contains("class Preview") && !s.contains("object Preview")), "no Scala Preview type"))
      .and(expect(rust.exists(_.contains("        name: c::Preview,\n")), rust.map(identity).fixtureAt("the generated sources")))
      .and(expect(rust.exists(_.contains("alias: Option<c::Preview>,")), "an optional preview"))
      .and(
        expect(
          rust.exists(_.contains("Self::Unknown { name: a0, alias: a1 } => write!(f, \"Unknown (name: {a0}, alias: {a1:?})\"),")),
          "a preview renders by its Display"
        )
      )
      .and(expect(rust.exists(s => !s.contains("pub struct Preview")), "no Rust Preview type"))
      .and(expect(rust.exists(_.contains("                c::field(\"name\", &c::Previewed, a0, inner)?,\n")), "the Rust preview codec"))
      .and(expect(scala.exists(_.contains("Codec.field(\"name\", Codec.preview, a.name, inner)")), "the Scala preview codec"))
      .and(expect(ts.exists(_.contains("name: c.required(\"name\", c.preview)")), "the TypeScript preview codec"))
      .and(
        expect(
          ts.exists(_.contains("import type { Preview } from \"../preview.js\";")),
          ts.map(identity).fixtureAt("the generated sources")
        )
      )
      .and(
        expect(ts.exists(_.contains("  | { readonly kind: \"Unknown\"; readonly name: Preview; readonly alias?: Preview }")), "TS field")
      )
      .and(expect(ts.exists(s => !s.contains("export interface Preview") && !s.contains("export const Preview")), "no TS Preview type"))
      .and(expect(gen(family).exists(_.typescript.forall(!_._2.contains("../preview.js"))), "no import without a preview field"))
  }

  pureTest("a preview is an error's field only, and the rule preview has the preview's fields") {
    def both(cddl: String) = outside(gen(cddl)) && outside(Main.generate(Vector("t" -> cddl), "p"))
    val p = "preview = { \"head\": text, \"length\": uint .le 9007199254740991 }\n"
    expect(both(p + "r = { \"p\": preview }\n"), "a record field")
      .and(expect(both(p + "r = [* preview]\n"), "an array element"))
      .and(expect(both(p + "r = { * text => preview }\n"), "a map value"))
      .and(expect(both(p + "r = preview\n"), "an alias"))
      .and(expect(both(p + "r = preview / s\ns = { \"x\": uint }\n"), "a choice alternative"))
      .and(
        expect(
          both("e-kind = \"A\" / \"B\"\ne = { \"kind\": \"A\", \"p\": preview // \"kind\": \"B\" }\npreview = text\n"),
          "a text preview"
        )
      )
      .and(expect(both("preview = { \"head\": text }\n"), "a preview without its length"))
      .and(expect(both("preview = { \"head\": text, \"length\": uint }\n"), "a length past 2^53 - 1, which an SDK could not hold"))
      .and(expect(both("preview = { \"head\": text, \"length\": uint, \"x\": uint }\n"), "a preview with another field"))
      .and(expect(gen(p).isRight, "the rule alone is fine"))
      .and(
        expect(
          SdkSources
            .generate(
              Vector(
                "a" -> p,
                "b" -> ";# import a as a\ne-kind = \"A\" / \"B\"\ne = { \"kind\": \"A\", \"p\": a.preview // \"kind\": \"B\" }\nPreview = uint\n"
              )
            )
            .swap
            .exists {
              case GenError.ReservedName(_, Language.TypeScript, "Preview") => true
              case _                                                        => false
            },
          "a type named Preview beside an error holding the imported Preview"
        )
      )
  }

  pureTest("a kind rule naming a rule that does not resolve keeps that resolution error") {
    val cddl = "e-kind = \"A\" / missing\ne = { \"kind\": \"A\" // \"kind\": \"B\" }\n"
    expect
      .same(Left(GenError.UnresolvedName("t", "missing")), gen(cddl).map(_ => ()))
      .and(expect.same(Left(GenError.UnresolvedName("t", "missing")), Main.generate(Vector("t" -> cddl), "p").map(_ => ())))
  }

  pureTest("an error family's shape is checked in every language") {
    def both(cddl: String) = outside(gen(cddl)) && outside(Main.generate(Vector("t" -> cddl), "p"))
    val kinds = "e-kind = \"A\" / \"B\"\n"
    expect(both("e = { \"kind\": \"A\" // \"kind\": \"B\" }\n"), "no kind rule")
      .and(expect(both("e-kind = \"B\" / \"A\"\ne = { \"kind\": \"A\" // \"kind\": \"B\" }\n"), "kinds out of order"))
      .and(expect(both("e-kind = \"A\" / \"A\"\ne = { \"kind\": \"A\" // \"kind\": \"A\" }\n"), "a repeated kind"))
      .and(expect(both("e-kind = \"a\" / \"B\"\ne = { \"kind\": \"a\" // \"kind\": \"B\" }\n"), "a kind that is not PascalCase"))
      .and(expect(both(kinds + "e = { \"kind\": \"A\" // \"x\": uint }\n"), "an alternative without a kind"))
      .and(expect(both(kinds + "e = { \"kind\": \"A\", \"b\": bytes // \"kind\": \"B\" }\n"), "a bytes field"))
      .and(expect(both(kinds + "e = { \"kind\": \"A\", \"b\": [* uint] // \"kind\": \"B\" }\n"), "a collection field"))
      .and(expect(both(kinds + "e = { \"kind\": \"A\" // \"kind\": \"B\" }\nr = { \"e\": e }\n"), "an error as a wire field"))
      .and(
        expect(
          gen("e-kind = \"Ok\" / \"B\"\ne = { \"kind\": \"Ok\" // \"kind\": \"B\" }\n").swap.exists {
            case GenError.ReservedName(_, Language.Rust, "Ok") => true
            case _                                             => false
          },
          "a variant named like what the generated Rust refers to"
        )
      )
      .and(
        expect(
          Main
            .generate(Vector("t" -> "e-kind = \"String\" / \"B\"\ne = { \"kind\": \"String\", \"a\": uint // \"kind\": \"B\" }\n"), "p")
            .swap
            .exists {
              case GenError.ReservedName(_, Language.Scala, "String") => true
              case _                                                  => false
            },
          "a case named like a type the generated Scala refers to"
        )
      )
  }
}
