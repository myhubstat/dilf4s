package xyz.kd5ujc.modelsgen

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.effect.IO
import cats.syntax.all._

import xyz.kd5ujc.test.fixtureAt

import weaver.SimpleIOSuite

/**
 * The Go emitter: the committed Go models under `lang/go` are exactly what the generator makes of `shared/schemas`
 * (same files, same bytes, nothing left over from a removed schema; CI runs this, so stale Go models fail it), the
 * reviewed golden snapshot of the modules the Scala golden covers, and the shapes and refusals the Go output relies on.
 */
object GoEmitterSuite extends SimpleIOSuite {

  private val generated: IO[SdkSources] =
    SdkSources
      .readSchemas(Paths.get("shared", "schemas"))
      .flatMap(s => IO.fromEither(SdkSources.generate(s).leftMap(e => GenError.Failure(e))))

  /** The committed generated Go files of `root`'s scope are exactly `fresh`. */
  private def compare(fresh: Vector[(String, String)], root: String, command: String): IO[weaver.Expectations] =
    for {
      committed <- SdkSources.listGenerated(SdkSources.GoDir, GoEmitter.scope(root))
      files     <- committed.traverse(f => IO.blocking(Files.readString(SdkSources.GoDir.resolve(f), UTF_8)).map(f -> _))
    } yield {
      val expected = fresh.toMap
      val present = files.toMap
      val stale = expected.collect { case (name, src) if !present.get(name).contains(src) => name }.toList.sorted
      val extra = present.keySet.diff(expected.keySet).toList.sorted
      expect(
        stale.isEmpty && extra.isEmpty,
        s"Go models under ${SdkSources.GoDir}/${GoEmitter.scope(root)} are stale (${(stale ++ extra).mkString(", ")}); regenerate with: $command"
      )
    }

  test("committed Go models match shared/schemas") {
    generated.flatMap { g =>
      compare(g.go, GoEmitter.DefaultRoot, SdkSources.Regenerate).map(
        _.and(expect.same(35, g.go.size))
      )
    }
  }

  test("committed Go emitter fixtures match their schemas") {
    SdkSources
      .readSchemas(SdkSources.GoFixtureSchemas)
      .flatMap(s =>
        IO.fromEither(
          SdkSources
            .generateGo(s, SdkSources.GoFixtureRoot, "lang/go/internal/fixtures/schemas")
            .leftMap(e => GenError.Failure(e))
        )
      )
      .flatMap(g => compare(g, SdkSources.GoFixtureRoot, SdkSources.RegenerateGoFixtures))
  }

  /** The modules of the Scala golden snapshot (CanonicalEmitterSuite). */
  private val goldenModules = List(
    "merkle",
    "trie",
    "poseidon",
    "storage",
    "bloom",
    "crypto",
    "crypto-errors",
    "hash-errors",
    "codec-errors",
    "jlvm",
    "jlvm-errors",
    "store-errors",
    "proofs-errors",
    "bloom-errors",
    "limits"
  )

  /** Regenerate with SdkMain (lang/go), then copy each module's file to `golden/go/<module>.go`. */
  test("generated Go for shared/schemas matches the reviewed golden snapshot") {
    generated.flatMap { g =>
      val out = g.go.toMap
      goldenModules.traverse { m =>
        IO.blocking(Files.readString(Paths.get(s"lang/scala/models-gen/src/test/resources/golden/go/$m.go"), UTF_8))
          .map(golden => expect(out.get(GoEmitter.pathOf(m)).contains(golden), s"$m differs from its golden snapshot"))
      }.map(_.combineAll)
    }
  }

  private def gen(modules: (String, String)*): Either[GenError, Map[String, String]] =
    SdkSources.generate(modules.toVector).map(_.go.toMap)

  private def go(cddl: String, module: String = "t"): Either[GenError, String] =
    gen(module -> cddl).map(_.getOrElse(GoEmitter.pathOf(module), ""))

  /** Go's source of `cddl` from its emitter alone, for a schema another language's emitter refuses. */
  private def goOnly(cddl: String, module: String = "t"): Either[GenError, String] =
    CddlParser
      .parse(cddl)
      .leftMap(GenError.Parse(module, _))
      .flatMap(f => new Profile(Schema.build(Vector(module -> Vector(f)))).module(module))
      .flatMap(models => new GoEmitter(models.toMap).module(module).map(_._2))

  pureTest("a record is a struct of exported fields; a literal field is left out, an optional one is an Optional") {
    val out = go("r = { \"version\": 1, \"content-hash\": bytes, ? \"note\": text, \"n\": uint .le 255 }\n")
    expect(
      out.exists(_.contains("type R struct {\n\t// ContentHash is the `content-hash` entry.\n\tContentHash []byte\n")),
      out.map(identity).fixtureAt("the generated sources")
    )
      .and(expect(out.exists(_.contains("\tNote core.Optional[string]\n")), "optional"))
      .and(expect(out.exists(_.contains("\tN uint32\n")), "the smallest native integer"))
      .and(expect(out.exists(s => !s.contains("Version ")), "a literal carries no data"))
      .and(expect(out.exists(_.contains("core.Required(f, \"version\", core.LiteralInt{Lit: 1})")), "but is checked"))
      .and(expect(out.exists(_.contains("func EncodeR(x R, at core.Encoding) (core.Value, error) {")), "the encoder"))
      .and(expect(out.exists(_.contains("func DecodeR(v core.Value) (R, error) {")), "the decoder"))
      .and(expect(out.exists(_.contains("core.Required(f, \"n\", core.Uint32In{Lo: 0, Hi: 255})")), "a field's codec value"))
      .and(
        expect(
          out.exists(
            _.contains(
              "type RCodec struct{ core.NoMisuse }\n\n// Encode is EncodeR.\n" +
              "func (RCodec) Encode(x R, at core.Encoding) (core.Value, error) {\n\treturn EncodeR(x, at)\n}\n"
            )
          ),
          "the codec value, which composites and entry points take"
        )
      )
  }

  pureTest("a choice with records is a sealed interface; a record of another package is wrapped, a text is a struct") {
    val a = "item = { \"x\": uint }\n"
    val b = ";# import a as a\nchoice = a.item / local / \"empty\"\nlocal = { \"y\": uint }\n"
    val out = gen("a" -> a, "b" -> b).map(_.getOrElse(GoEmitter.pathOf("b"), ""))
    expect(out.exists(_.contains("type Choice interface {\n\tisChoice()\n}")), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains("type ChoiceItem struct {\n\t// Value is the alternative.\n\tValue a.Item\n}")), "wrapped"))
      .and(expect(out.exists(_.contains("func (Local) isChoice() {}")), "a record of the package is its own alternative"))
      .and(expect(out.exists(_.contains("type ChoiceEmpty struct{}")), "a text"))
      .and(
        expect(
          out.exists(
            _.contains(
              "func (x ChoiceItem) ShowAt(s *core.Show, depth int) {\n\ts.Text(\"{\")\n\tcore.ShowValue(s, depth, x.Value)\n" +
              "\ts.Text(\"}\")\n}"
            )
          ),
          "a wrapper shows its value within a recursive model's bound, as fmt formats it"
        )
      )
      .and(
        expect(
          out.exists(
            _.contains(
              "func (x *ChoiceItem) ShowPointer(s *core.Show, depth int) {\n\tcore.ShowPointerOf(core.ShowValue[ChoiceItem])(s, depth, x)\n}"
            )
          ),
          "a pointer to a wrapper, never followed when nil"
        )
      )
      .and(expect(out.exists(s => !s.contains("func (x ChoiceEmpty) ShowAt")), "a text's struct holds nothing to show"))
      .and(
        expect(
          out.exists(
            _.contains(
              "import (\n\t\"github.com/scasplte2/dilf4s/lang/go/core\"\n\t\"github.com/scasplte2/dilf4s/lang/go/core/generated/a\"\n)"
            )
          ),
          "imports"
        )
      )
  }

  pureTest("a text-keyed map is a core.TextMap, whose keys are compared, never hashed") {
    val out = go("r = { \"m\": { * text => uint } }\nm = { * text => [* uint] }\n")
    expect(out.exists(_.contains("\tM core.TextMap[uint64]\n")), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains("type M = core.TextMap[[]uint64]")), "an alias"))
      .and(expect(out.exists(s => !s.contains("map[string]")), "no Go map"))
  }

  pureTest("a choice of texts alone, and named texts, are a string type with a constant per member") {
    val out = go("kind = \"a\" / \"b-c\"\nop = op-not / op-eq\nop-not = \"!\"\nop-eq = \"==\"\n")
    expect(out.exists(_.contains("type Kind string")), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains("const KindBC Kind = \"b-c\"")), "a member"))
      .and(expect(out.exists(_.contains("const OpNot Op = \"!\"")), "a named text"))
      .and(expect(out.exists(_.contains("func AllOp() []Op {\n\treturn []Op{OpNot, OpEq}\n}")), "every member"))
      .and(expect(out.exists(_.contains("func (x Kind) ShowAt(s *core.Show, _ int) { s.Text(string(x)) }")), "shown as text"))
      .and(expect(out.exists(_.contains("func (x Op) ShowAt(s *core.Show, _ int) { s.Text(string(x)) }")), "named texts too"))
      .and(
        expect(
          out.exists(
            _.contains("func (x *Kind) ShowPointer(s *core.Show, depth int) {\n\tcore.ShowPointerOf(core.ShowValue[Kind])(s, depth, x)\n}")
          ),
          "a pointer to one, never followed when nil"
        )
      )
  }

  pureTest("an enumeration is numbered from 1, written as its integers, however wide") {
    val out = go("e = &(low: -18446744073709551616, high: 18446744073709551615, one: 1)\n")
    expect(out.exists(_.contains("const ELow E = 1")), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains("\tcase EOne:\n\t\treturn core.IntOf(1)")), "a narrow wire"))
      .and(
        expect(
          out.exists(
            _.contains(
              "\tcase ELow:\n\t\treturn core.BigBound{Negative: true, Magnitude: \"\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\"}.Int()"
            )
          ),
          "a wide one"
        )
      )
  }

  pureTest("an error family is a sealed interface of kind structs; an error's error is Err, which it unwraps to") {
    val cddl =
      "inner-kind = \"A\" / \"B\"\ninner = { \"kind\": \"A\" // \"kind\": \"B\" }\n" +
      "outer-kind = \"Wrap\" / \"Bare\"\nouter = { \"kind\": \"Wrap\", \"error\": inner // \"kind\": \"Bare\", \"n\": uint }\n"
    val out = go(cddl)
    expect(
      out.exists(_.contains("type Outer interface {\n\terror\n\t// Kind is the error's kind.\n\tKind() OuterKind\n\tisOuter()\n}")),
      out.map(identity).fixtureAt("the generated sources")
    )
      .and(expect(out.exists(_.contains("\tErr Inner\n")), "Err"))
      .and(expect(out.exists(_.contains("func (e OuterWrap) Unwrap() error {\n\treturn e.Err\n}")), "Unwrap"))
      .and(expect(out.exists(_.contains("return fmt.Sprintf(\"Bare (n: %v)\", e.N)")), "Error"))
      .and(
        expect(
          out.exists(
            _.contains(
              "func EncodeOuter(x Outer, at core.Encoding) (core.Value, error) {\n\tinner, err := at.Nested()\n\tif err != nil {\n" +
              "\t\treturn core.Value{}, err\n\t}\n\tswitch e := x.(type) {\n\tcase OuterWrap:\n" +
              "\t\tf0, err := core.EncodeLiteralText(\"Wrap\", inner)\n\t\tif err != nil {\n\t\t\treturn core.Value{}, err\n\t\t}\n" +
              "\t\tf1, err := EncodeInner(e.Err, inner)\n"
            )
          ),
          "the encoder: the kind, then the fields"
        )
      )
      .and(
        expect(
          out.exists(
            _.contains(
              "\t\treturn inner.Record(core.Req(\"kind\", f0), core.Req(\"n\", f1))\n\t}\n\treturn core.Value{}, core.NoAlternative(\"Outer\")\n}"
            )
          ),
          "a foreign type"
        )
      )
      .and(
        expect(
          out.exists(
            _.contains(
              "func DecodeOuter(v core.Value) (Outer, error) {\n\ti, err := core.KindOf(v, []string{\"Wrap\", \"Bare\"})\n" +
              "\tif err != nil {\n\t\treturn nil, err\n\t}\n\tswitch i {\n\tcase 0:\n\t\tf, err := core.RecordFields(v, \"kind\", \"error\")\n"
            )
          ),
          "the decoder, by kind"
        )
      )
      .and(
        expect(out.exists(_.contains("\tdefault:\n\t\tf, err := core.RecordFields(v, \"kind\", \"n\")\n")), "the last kind is the default")
      )
      .and(
        expect(
          go(
            "k = \"x\" / \"y\"\ne-kind = \"A\" / \"B\"\ne = { \"kind\": \"A\", \"ks\": [1*3 k], \"p\": preview // \"kind\": \"B\" }\npreview = { \"head\": text, \"length\": uint .le 9007199254740991 }\n"
          )
            .exists(o =>
              o.contains("\tKs []K\n") && o.contains(
                "core.VecOf[K]{Lo: 1, Hi: core.Some(3), Elem: KCodec{}}.Encode(e.Ks, inner)"
              ) &&
              o.contains("core.EncodePreview(e.P, inner)") && o.contains("core.Required(f, \"p\", core.PreviewCodec{})")
            ),
          "a bounded array (G1) and a preview"
        )
      )
      .and(
        expect(
          go("k-kind = \"A\" / \"B\"\nk = { \"kind\": \"A\", \"Kind\": uint .le 3 // \"kind\": \"B\" }\n").swap.exists {
            case GenError.ReservedName(_, Language.Go, "Kind") => true
            case _                                             => false
          },
          "a field named like a method"
        )
      )
  }

  pureTest("a family of one kind is a sealed interface of its one kind, decoded without a switch; its kinds a closed text type") {
    val out = go("w = { \"kind\": \"Only\", \"n\": uint .le 3 }\nw-kind = \"Only\"\n")
    expect(
      out.exists(_.contains("type W interface {\n\terror\n\t// Kind is the error's kind.\n\tKind() WKind\n\tisW()\n}")),
      out.map(identity).fixtureAt("the generated sources")
    )
      .and(expect(out.exists(_.contains("type WKind string")), "its kinds: a closed text type"))
      .and(expect(out.exists(_.contains("const WKindOnly WKind = \"Only\"")), "of its one kind"))
      .and(
        expect(
          out.exists(
            _.contains(
              "func DecodeW(v core.Value) (W, error) {\n\tif _, err := core.KindOf(v, []string{\"Only\"}); err != nil {\n\t\treturn nil, err\n\t}\n" +
              "\tf, err := core.RecordFields(v, \"kind\", \"n\")\n"
            )
          ),
          "decoded by its kind, then its fields, with no switch"
        )
      )
      .and(expect(out.exists(o => !o.contains("switch i {")), "no switch of one case"))
  }

  pureTest("a field holding its own record by value is a pointer; one held through an interface or slice is not") {
    // a value cycle through three rules, which Rust's walks refuse (`ProfileRefusal.RecursionThroughSeveral`)
    val out = goOnly("a = { \"b\": b, \"u\": u, \"l\": [* a] }\nb = { ? \"a\": a }\nu = a / c\nc = { \"z\": uint }\n")
    expect(out.exists(_.contains("\tB *B\n")), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains("\tA core.Optional[*A]\n")), "an optional pointer"))
      .and(expect(out.exists(_.contains("\tU U\n")), "a choice is an interface"))
      .and(expect(out.exists(_.contains("\tL []A\n")), "a slice"))
  }

  pureTest("each record of a recursive model's cycle formats itself within a bound; a record of no cycle does not") {
    // a cycle through three rules, which Rust's walks refuse (`ProfileRefusal.RecursionThroughSeveral`)
    val out = goOnly("a = { \"b\": b, \"u\": u, \"l\": [* a] }\nb = { ? \"a\": a }\nu = a / c\nc = { \"z\": uint }\n")
    val shows = Vector(
      "\ts.Text(\"B: \")\n\tcore.ShowPointerOf(core.ShowValue[B])(s, depth+1, x.B)\n",
      "\ts.Text(\", U: \")\n\tcore.ShowValue[U](s, depth+1, x.U)\n",
      "\ts.Text(\", L: \")\n\tcore.ShowSliceOf(core.ShowValue[A])(s, depth+1, x.L)\n",
      "\ts.Text(\"A: \")\n\tcore.ShowOptionalOf(core.ShowPointerOf(core.ShowValue[A]))(s, depth+1, x.A)\n"
    )
    val methods = for {
      t <- Vector("A", "B")
      m <- Vector(
        s"func (x $t) ShowAt(s *core.Show, depth int) {\n\tif !s.Open(depth, \"$t{\") {\n\t\treturn\n\t}\n",
        s"func (x $t) String() string { return core.ShowOf(x) }\n",
        s"func (x $t) Format(f fmt.State, verb rune) { core.FormatShown(f, verb, x) }\n",
        s"func (x *$t) ShowPointer(s *core.Show, depth int) {\n\tcore.ShowPointerOf(core.ShowValue[$t])(s, depth, x)\n}\n"
      )
    } yield m
    (shows ++ methods)
      .map(code => expect(out.exists(_.contains(code)), s"generates $code"))
      .reduce(_ and _)
      .and(expect(out.exists(!_.contains("func (x C) ShowAt")), "a record of no cycle formats as fmt does"))
      .and(expect(out.exists(_.contains("import (\n\t\"fmt\"\n")), "imports fmt"))
      .and(expect(go("r = { \"x\": uint }\n").exists(s => !s.contains("ShowAt") && !s.contains("\"fmt\"")), "nothing shown, no fmt"))
  }

  pureTest("a recursive model's record imports the package each alias it holds expands to, another module's alias included") {
    val leaf = "item = { \"v\": uint }\n"
    val middle = ";# import leaf as leaf\nitems = [* leaf.item]\n"
    val top = ";# import middle as middle\nchain = { \"items\": middle.items, ? \"next\": chain }\n"
    val out = gen("leaf" -> leaf, "middle" -> middle, "top" -> top).map(_.getOrElse(GoEmitter.pathOf("top"), ""))
    val path = "github.com/scasplte2/dilf4s/lang/go/core/generated"
    expect(out.exists(_.contains("\tcore.ShowSliceOf(core.ShowValue[leaf.Item])(s, depth+1, x.Items)\n")), "the alias expanded")
      .and(
        expect(
          out.exists(
            _.contains(s"import (\n\t\"fmt\"\n\t\"github.com/scasplte2/dilf4s/lang/go/core\"\n\t\"$path/leaf\"\n\t\"$path/middle\"\n)")
          ),
          out.map(identity).fixtureAt("the generated sources")
        )
      )
      // a record of no cycle names the alias alone
      .and(
        expect(
          gen("leaf" -> leaf, "middle" -> middle, "flat" -> ";# import middle as middle\nflat = { \"items\": middle.items }\n")
            .exists(m => m.get(GoEmitter.pathOf("flat")).exists(!_.contains(s"$path/leaf"))),
          "no leaf import"
        )
      )
  }

  pureTest("a field of a recursive model's record named like a method its type has is refused, as is a core module's Show") {
    def refused(key: String, method: String) =
      Left(
        GenError.Unsupported(
          "t:n",
          UnsupportedFeature.OutsideProfile(ProfileRefusal.ForLanguage(Language.Go, ProfileRefusal.MethodField(key, method)))
        )
      )
    Vector("string" -> "String", "format" -> "Format", "show-at" -> "ShowAt", "show-pointer" -> "ShowPointer").map {
      case (key, method) => expect.same(refused(key, method), goOnly(s"n = { \"$key\": uint, ? \"next\": n }\n"))
    }
      .reduce(_ and _)
      // a record of no cycle has no such method
      .and(
        expect(
          goOnly("r = { \"string\": uint, \"format\": uint, \"show-at\": uint, \"show-pointer\": uint }\n").isRight,
          "no cycle, no methods"
        )
      )
      .and(
        expect.same(
          Some(GenError.ReservedName("codec-errors", Language.Go, "Show")),
          gen("codec-errors" -> "show = uint\n").swap.toOption
        )
      )
  }

  pureTest("names Go would declare twice, packages it could not import, and cycles between packages are generator errors") {
    expect(
      gen("t" -> "x = uint\nencode-x = { \"y\": uint }\n").swap.exists {
        case GenError.NameClash(_, "EncodeX", _) => true
        case _                                   => false
      },
      "EncodeX twice"
    )
      .and(
        expect(
          gen("x-y" -> "r = uint\n", "xy" -> "s = uint\n").swap.exists {
            case GenError.NameClash("Go packages", "xy", _) => true
            case _                                          => false
          },
          "two modules, one package"
        )
      )
      .and(
        expect(
          gen("map" -> "r = uint\n").swap.exists {
            case GenError.ReservedName("map", Language.Go, "map") => true
            case _                                                => false
          },
          "a keyword"
        )
      )
      // the parameters of a recursive model's ShowAt and Format, which would shadow a package of that name
      .and(expect.same(Left(GenError.ReservedName("s", Language.Go, "s")), gen("s" -> "r = uint\n")))
      .and(expect.same(Left(GenError.ReservedName("verb", Language.Go, "verb")), gen("verb" -> "r = uint\n")))
      .and(
        expect.same(
          Left(
            GenError.Unsupported(
              "a:*",
              UnsupportedFeature.OutsideProfile(ProfileRefusal.ForLanguage(Language.Go, ProfileRefusal.ImportCycle(Vector("a", "b", "a"))))
            )
          ),
          // modules that import each other, though no value holds itself (Rust refuses a value cycle through two records)
          gen(
            "a" -> ";# import b as b\nr = { \"x\": b.s }\nq = { \"w\": uint }\n",
            "b" -> ";# import a as a\ns = { \"y\": uint }\nt = { \"z\": a.q }\n"
          )
        )
      )
      .and(
        expect.same(
          Left(
            GenError.Unsupported(
              "limits:*",
              UnsupportedFeature.OutsideProfile(ProfileRefusal.ForLanguage(Language.Go, ProfileRefusal.CoreReferences(Vector("m"))))
            )
          ),
          gen("limits" -> ";# import m as m\nr = m.s\n", "m" -> "s = uint\n")
        )
      )
      .and(
        expect(
          gen("codec-errors" -> "value = uint\n").swap.exists {
            case GenError.ReservedName(_, Language.Go, "Value") => true
            case _                                              => false
          },
          "a core module declaring what core declares"
        )
      )
      .and(
        expect.same(
          Some(GenError.ReservedName("codec-errors", Language.Go, "HexTooLong")),
          // a core module declaring the hex refusal core declares by hand
          gen("codec-errors" -> "hex-too-long = uint\n").swap.toOption
        )
      )
  }

  pureTest("keys whose exported Go names collide are refused in every language") {
    def clash(e: Either[GenError, ?]) = e.swap.exists { case GenError.NameClash(_, _, _) => true; case _ => false }
    val cddl = "r = { \"xY\": uint, \"XY\": uint }\n"
    expect(clash(SdkSources.generate(Vector("t" -> cddl))), "SDKs").and(expect(clash(Main.generate(Vector("t" -> cddl), "p")), "Scala"))
  }

  pureTest("the generated test lists every model with a codec, error families included") {
    val out = gen("t" -> "r = { \"x\": uint }\nk = \"a\" / \"b\"\ne-kind = \"A\" / \"B\"\ne = { \"kind\": \"A\" // \"kind\": \"B\" }\n")
      .map(_.getOrElse(GoEmitter.RegistryPath, ""))
    expect(out.exists(_.contains("\t\tmodel(\"t:r\", t.DecodeR, t.EncodeR),")), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains("\t\tmodel(\"t:k\", t.DecodeK, t.EncodeK),")), "a text type"))
      .and(expect(out.exists(_.contains("\t\tmodel(\"t:e\", t.DecodeE, t.EncodeE),")), "a family"))
  }

  pureTest("a family's codec functions are declarations too: a rule named like one is a name clash") {
    expect.same(
      Left(GenError.NameClash("t", "EncodeSampleError", Vector("encode-sample-error", "sample-error"))),
      go("sample-error-kind = \"A\" / \"B\"\nsample-error = { \"kind\": \"A\" // \"kind\": \"B\" }\nencode-sample-error = uint\n")
    )
  }

  pureTest("a rule's codec type is a declaration too: a rule named like one is a name clash") {
    expect.same(Left(GenError.NameClash("t", "XCodec", Vector("x", "x-codec"))), go("x = { \"n\": uint }\nx-codec = uint\n"))
  }

  pureTest("a choice decodes by the selector's index, its last alternative the default: no unknown index") {
    val out = go("u = r / \"x\"\nr = { \"n\": uint }\n")
    expect(
      out.exists(
        _.contains(
          "\tswitch i {\n\tcase 0:\n\t\trec, err := DecodeR(v)\n\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\treturn rec, nil\n\tdefault:\n\t\treturn UX{}, nil\n\t}\n}"
        )
      ),
      out.map(identity).fixtureAt("the generated sources")
    ).and(expect(out.exists(s => !s.contains("UnknownAlternative")), "no unknown alternative"))
  }
}
