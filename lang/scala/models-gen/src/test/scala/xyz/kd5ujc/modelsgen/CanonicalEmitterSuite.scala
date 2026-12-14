package xyz.kd5ujc.modelsgen

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.syntax.all._

import xyz.kd5ujc.test.fixtureAt

import weaver.FunSuite

object CanonicalEmitterSuite extends FunSuite {

  private def read(path:      String): String = new String(Files.readAllBytes(Paths.get(path)), UTF_8)
  private def gen(cddl:       String): Either[GenError, String] = Main.generate(Vector("t" -> cddl), "p").map(_.foldMap(_._2))
  private def violation(cddl: String): Option[UnsupportedFeature] = gen(cddl).swap.toOption.collect { case GenError.Unsupported(_, f) => f }

  /** G2's refusal of free text in rule `rule`'s kind `kind`, field `field`. */
  private def textIn(rule: String, kind: String, field: String): GenError =
    GenError.Unsupported(rule, UnsupportedFeature.OutsideProfile(ProfileRefusal.FreeTextInError(kind, field)))

  /** Regenerate with: tools/sbt "modelsGen/runMain xyz.kd5ujc.modelsgen.Main shared/schemas <dir> xyz.kd5ujc.models". */
  test("generated sources for shared/schemas match the reviewed golden snapshot") {
    val modules =
      List(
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
    val out = Main.generate(modules.toVector.map(m => m -> read(s"shared/schemas/$m.cddl")), "xyz.kd5ujc.models").map(_.toMap)
    modules.foldMap(m => expect.same(Right(Some(read(s"lang/scala/models-gen/src/test/resources/golden/$m.scala"))), out.map(_.get(m))))
  }

  test("native error ownership is limited to the exact registered families") {
    import CanonicalEmitter.NativeErrorFamily
    val rules = Vector(
      QName("codec-errors", "canonical-error"),
      QName("jlvm-errors", "jlvm-error"),
      QName("jlvm-errors", "jlvm-crypto-cause"),
      QName("jlvm-errors", "jlvm-warning"),
      QName("crypto-errors", "sigma-error"),
      QName("crypto-errors", "sigma-prover-error"),
      QName("crypto-errors", "crypto-error"),
      QName("crypto-errors", "key-error"),
      QName("crypto-errors", "ecrecover-error"),
      QName("crypto-errors", "ecrecover-key-fault"),
      QName("crypto-errors", "vrf-error"),
      QName("crypto-errors", "kes-error"),
      QName("crypto-errors", "zk-error"),
      QName("crypto-errors", "groth16-error"),
      QName("proofs-errors", "merkle-error"),
      QName("proofs-errors", "trie-error"),
      QName("proofs-errors", "poseidon-merkle-error"),
      QName("proofs-errors", "versioned-trie-error"),
      QName("store-errors", "store-error"),
      QName("bloom-errors", "bloom-error")
    )
    val cddl = """extra-kind = "Failed" / "Missing"
                  |extra = { "kind": "Failed" // "kind": "Missing" }
                  |""".stripMargin
    val generated = Main.generate(Vector("jlvm-errors" -> cddl), "p").map(_.map(_._2).mkString)
    val view = Main
      .generate(
        Vector(
          "jlvm-errors" -> "jlvm-crypto-cause-kind = \"Closed\" / \"Other\"\njlvm-crypto-cause = { \"kind\": \"Closed\" // \"kind\": \"Other\" }\n"
        ),
        "p"
      )
      .map(_.map(_._2).mkString)
    val written = Main
      .generate(
        Vector(
          "bloom-errors" -> "bloom-error-kind = \"Closed\" / \"Other\"\nbloom-error = { \"kind\": \"Closed\" // \"kind\": \"Other\" }\n"
        ),
        "p"
      )
      .map(_.map(_._2).mkString)
    val textual = Main
      .generate(
        Vector(
          "store-errors" -> "store-error-kind = \"Closed\" / \"Other\"\nstore-error = { \"kind\": \"Closed\", \"why\": text // \"kind\": \"Other\" }\n"
        ),
        "p"
      )
      .map(_.map(_._2).mkString)
    val nestedText = Main
      .generate(
        Vector(
          "store-errors" -> ("reason-kind = \"Said\" / \"Quiet\"\nreason = { \"kind\": \"Said\", \"what\": text // \"kind\": \"Quiet\" }\n" +
          "store-error-kind = \"Closed\" / \"Other\"\nstore-error = { \"kind\": \"Closed\", \"why\": reason // \"kind\": \"Other\" }\n")
        ),
        "p"
      )
      .map(_.map(_._2).mkString)
    expect
      .same(rules, NativeErrorFamily.values.toVector.map(_.rule))
      .and(
        expect.same(
          Vector(
            "xyz.kd5ujc.core.canonical.CanonicalError",
            "xyz.kd5ujc.jlvm.JlvmError",
            "xyz.kd5ujc.jlvm.CryptoCause",
            "xyz.kd5ujc.jlvm.Warning",
            "xyz.kd5ujc.crypto.sigma.SigmaError",
            "xyz.kd5ujc.crypto.sigma.SigmaProver.Error",
            "xyz.kd5ujc.crypto.signing.CryptoError",
            "xyz.kd5ujc.crypto.keys.KeyError",
            "xyz.kd5ujc.crypto.signing.Ecrecover.Error",
            "xyz.kd5ujc.crypto.signing.Ecrecover.KeyFault",
            "xyz.kd5ujc.crypto.vrf.VrfError",
            "xyz.kd5ujc.crypto.kes.KesError",
            "xyz.kd5ujc.crypto.zk.ZkError",
            "xyz.kd5ujc.crypto.zk.Groth16Error",
            "xyz.kd5ujc.accumulators.merkle.MerkleError",
            "xyz.kd5ujc.accumulators.trie.TrieError",
            "xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError",
            "xyz.kd5ujc.accumulators.versioned.VersionedTrieError",
            "xyz.kd5ujc.storage.StoreError",
            "xyz.kd5ujc.core.bloom.BloomError"
          ),
          NativeErrorFamily.values.toVector.map(_.native)
        )
      )
      .and(
        expect(
          written.exists(
            _.contains(
              " * The wire view of the reference's native `xyz.kd5ujc.core.bloom.BloomError`, which projects onto it through a\n" +
              " * `xyz.kd5ujc.core.canonical.WireProjection[xyz.kd5ujc.core.bloom.BloomError, BloomError]` (conformance.md section 6).\n"
            )
          ),
          written.map(identity).fixtureAt("a native family's view, its projection written")
        )
      )
      .and(
        expect(
          view.exists(
            _.contains(
              " * The wire view of the reference's native `xyz.kd5ujc.jlvm.CryptoCause`, which projects onto it through a\n" +
              " * `xyz.kd5ujc.core.canonical.WireProjection[xyz.kd5ujc.jlvm.CryptoCause, JlvmCryptoCause]` (conformance.md section 6).\n"
            )
          ),
          view.map(identity).fixtureAt("the JLVM crypto cause's view, its projection written")
        )
      )
      .and(
        expect(
          view.exists(_.contains("  lazy val codec: Codec[JlvmCryptoCause] = Codec.leveled(")),
          "a native family's view has its codec (G4)"
        )
      )
      // a native family holding free text is refused (G2), as every family is, and so is one holding it through a
      // nested family, by the nested family holding it
      .and(expect.same(Left(textIn("store-errors:store-error", "Closed", "why")), textual))
      .and(expect.same(Left(textIn("store-errors:reason", "Said", "what")), nestedText))
      .and(expect.same(NativeErrorFamily.values.toVector.map(Some(_)), rules.map(NativeErrorFamily.fromRule)))
      .and(expect.same(None, NativeErrorFamily.fromRule(QName("jlvm-errors", "extra"))))
      .and(expect.same(Vector.fill(rules.size)(None), rules.map(q => NativeErrorFamily.fromRule(QName("other", q.name)))))
      .and(expect(generated.exists(_.contains("sealed trait Extra")), "an additional error family in the same module is generated"))
  }

  test("profile violations are typed generator errors") {
    def outside(cddl: String) = violation(cddl).exists { case UnsupportedFeature.OutsideProfile(_) => true; case _ => false }
    expect(outside("r = { 1: uint }\n"), "integer map key")
      .and(expect(outside("r = { \"a\": uint / text }\n"), "inline choice in a field"))
      .and(expect(outside("r = 1 / 2\n"), "unlabelled literal choice"))
      .and(expect(outside("r = { \"a\": { \"b\": uint } }\n"), "inline nested map"))
      .and(expect(outside("r = { * \"a\": uint }\n"), "repeated literal key"))
      .and(expect(gen("r = #6.30([uint, uint])\n").isLeft, "tags"))
      .and(expect(gen("r = float\n").isLeft, "floats"))
  }

  test("profile refusals preserve exact reasons and input fields") {
    val cases = Vector(
      "r = { 1: uint }"                    -> ProfileRefusal.MapEntry(Ast.Occ.Once, Some(RKey.IntKey(1))),
      "r = { * \"a\": uint }"              -> ProfileRefusal.MapEntry(Ast.Occ.Star, Some(RKey.TextKey("a"))),
      "r = text .regexp \"[a-z]+\""        -> ProfileRefusal.UnsupportedPattern("[a-z]+"),
      "max-n = 1024\nr = { \"n\": max-n }" -> ProfileRefusal.ConstantInField(QName("t", "max-n")),
      "min-n = -1"                         -> ProfileRefusal.ConstantOutOfRange(-1),
      "k = \"a\" / \"b\"\nr = \"a\" / k"   -> ProfileRefusal.RepeatedTexts(Vector("a"))
    )
    cases.foldLeft(success) {
      case (acc, (cddl, reason)) =>
        acc.and(expect.same(Some(UnsupportedFeature.OutsideProfile(reason)), violation(cddl)))
    }
  }

  test("profile diagnostics render typed reasons at the presentation boundary") {
    expect
      .same(
        "outside the dilf4s canonical profile: constant -1 (a constant is a uint, 0..2^64-1)",
        UnsupportedFeature.OutsideProfile(ProfileRefusal.ConstantOutOfRange(-1)).message
      )
      .and(
        expect.same(
          "outside the dilf4s canonical profile: alias cycle through item (Rust)",
          UnsupportedFeature
            .OutsideProfile(ProfileRefusal.ForLanguage(Language.Rust, ProfileRefusal.AliasCycle(QName("t", "item"))))
            .message
        )
      )
      .and(
        expect.same(
          "outside the dilf4s canonical profile: optional literal field version (Go)",
          UnsupportedFeature.OutsideProfile(ProfileRefusal.ForLanguage(Language.Go, ProfileRefusal.OptionalLiteral("version"))).message
        )
      )
  }

  test("diagnostics distinguish field, member and declaration names") {
    val cases = Vector(
      ProfileRefusal.InvalidKeyIdentifier("x-y")  -> "key \"x-y\" has no identifier form",
      ProfileRefusal.InvalidMemberIdentifier("X") -> "member X has no identifier form",
      ProfileRefusal.NoExportedFieldName("x")     -> "key \"x\" has no exported Go name",
      ProfileRefusal.NoExportedTypeName("D")      -> "name D has no exported Go form",
      ProfileRefusal.MethodField("string", "String") ->
      "key \"string\" is String in Go, a method of its recursive model's type, which formats it within a bound",
      ProfileRefusal.ErrorField(FieldType.Ref(QName("m", "r"))) ->
      "error field of type r (an integer, a boolean, a kind, a pattern, a preview, an error or a bounded array)",
      ProfileRefusal.UnboundedErrorArray -> "an unbounded array in an error (an error's array has a finite maximum, [m*n T])",
      ProfileRefusal.ErrorFamilyInField(
        QName("m", "e")
      ) -> "error family e in field position (only a vector schema, *-vectors, holds an error)",
      ProfileRefusal.ErrorFamilyReached(QName("m", "e")) ->
      "a wire type reaching error family e (only a vector schema, *-vectors, holds an error)",
      ProfileRefusal.FreeTextInError("A", "what") ->
      "free text in an error (kind A, field \"what\"): an error holds a typed reason, and caller text as a preview"
    )
    cases.foldLeft(success) { case (acc, (reason, expected)) => acc.and(expect.same(expected, reason.message)) }
  }

  test("ambiguous choices are rejected; a key-disjoint choice is accepted") {
    expect
      .same(
        Some(UnsupportedFeature.AmbiguousAlternatives(Vector(QName("t", "a") -> QName("t", "b")))),
        violation("r = a / b\na = { \"x\": uint, ? \"y\": uint }\nb = { \"x\": uint }\n")
      )
      .and(expect(gen("r = a / b\na = { \"x\": uint }\nb = { \"y\": uint }\n").isRight))
  }

  test("names map deterministically and collide as errors; keywords are escaped") {
    expect(gen("a-b = uint\na_b = text\n").swap.exists { case GenError.NameClash(_, "AB", _) => true; case _ => false })
      .and(expect(gen("r = { \"new\": uint }\n").exists(_.contains("`new`: BigInt"))))
  }

  test("with several clashes, the first type name in order is the one reported") {
    expect.same(Left(GenError.NameClash("t", "AB", Vector("a-b", "a_b"))), gen("c-d = uint\nc_d = text\na-b = uint\na_b = text\n"))
  }

  test("text alternatives have exact naming refusals before emitting Scala") {
    expect
      .same(Left(GenError.NameClash("t:r", "AB", Vector("a-b", "a_b"))), gen("r = \"a-b\" / \"a_b\""))
      .and(
        expect.same(
          Left(GenError.Unsupported("t:r", UnsupportedFeature.OutsideProfile(ProfileRefusal.InvalidAlternativeName("!")))),
          gen("r = \"!\" / \"ok\"")
        )
      )
      .and(List("List", "R").foldMap { name =>
        expect.same(Left(GenError.ReservedName("t:r", Language.Scala, name)), gen(s"r = \"$name\" / \"ok\""))
      })
      .and(List("Set", "Vector", "Literal").foldMap { name =>
        expect
          .same(Left(GenError.ReservedName("t:r", Language.Scala, name)), gen(s"r = \"$name\" / rec\nrec = { \"x\": uint }"))
          .and(expect(gen(s"r = \"$name\" / \"ok\"").isRight, s"$name shadows no pure text enum dependency"))
      })
  }

  test("plain text alternatives and error kinds are enums with original wire spellings") {
    val result =
      gen("r = \"not-ready\" / \"ready\"\ne-kind = \"Failed\" / \"Missing\"\ne = { \"kind\": \"Failed\" // \"kind\": \"Missing\" }")
    expect(result.exists(_.contains("case NotReady extends R(\"not-ready\")")), result.toString)
      .and(expect(result.exists(_.contains("def kind: EKind = EKind.Failed")), result.toString))
      .and(expect(result.exists(_.contains("def fromWire(wire: String): Option[R]")), result.toString))
  }

  test("a rule named like a type the generated Scala refers to is a ReservedName in Scala") {
    val names = List(
      "big-int"           -> "BigInt",
      "boolean"           -> "Boolean",
      "byte-vector"       -> "ByteVector",
      "canonical"         -> "Canonical",
      "canonical-decoder" -> "CanonicalDecoder",
      "canonical-entries" -> "CanonicalEntries",
      "canonical-value"   -> "CanonicalValue",
      "codec"             -> "Codec",
      "int"               -> "Int",
      "list"              -> "List",
      "long"              -> "Long",
      "map"               -> "Map",
      "none"              -> "None",
      "option"            -> "Option",
      "set"               -> "Set",
      "some"              -> "Some",
      "string"            -> "String",
      "vector"            -> "Vector"
    )
    names.foldMap {
      case (rule, scala) => expect.same(Left(GenError.ReservedName("t", Language.Scala, scala)), gen(s"$rule = { \"x\": uint }\n"))
    }.and(expect(gen("either = { \"x\": uint }\nseq = uint\n").isRight, "names the generated code never uses stay available"))
      .and(
        expect(
          gen("decode-reason = { \"x\": uint }\ne = &(a: 1, b: 2)\n").exists(
            _.contains("toRight(xyz.kd5ujc.core.canonical.DecodeReason.UnknownEnumInteger(")
          ),
          "the core's DecodeReason is named in full, so a rule may be named like it (codec-errors' decode-reason)"
        )
      )
  }

  test("an enumeration case named like a term its body refers to is a ReservedName in Scala") {
    expect
      .same(Left(GenError.ReservedName("t:e", Language.Scala, "Codec")), gen("e = &(codec: 1, other: 2)\n"))
      .and(expect.same(Left(GenError.ReservedName("t:e", Language.Scala, "BigInt")), gen("e = &(big-int: 1, other: 2)\n")))
      .and(
        expect.same(Left(GenError.ReservedName("t:e", Language.Scala, "CanonicalDecoder")), gen("e = &(canonical-decoder: 1, other: 2)\n"))
      )
      .and(expect(gen("e = &(decode-reason: 1, other: 2)\n").isRight, "the core's DecodeReason is named in full"))
      .and(expect(gen("e = &(canonical: 1, string: 2)\n").isRight, "a case is a term, so it shadows no type"))
  }

  test("a field named like a member every case class has is a ReservedName in Scala") {
    expect
      .same(Left(GenError.ReservedName("t:r", Language.Scala, "hashCode")), gen("r = { \"hash-code\": uint }\n"))
      .and(expect.same(Left(GenError.ReservedName("t:r", Language.Scala, "productArity")), gen("r = { \"productArity\": uint }\n")))
      .and(expect.same(Left(GenError.ReservedName("t:r", Language.Scala, "wait")), gen("r = { \"wait\": uint }\n")))
      .and(expect(gen("r = { \"copy\": uint, \"equals\": uint }\n").isRight, "members a field may overload stay available"))
  }

  test("Scala walks a model that holds itself with stacks of its own, and derives the rest") {
    val out = gen("e = a / b\na = { \"x\": e, \"y\": [* e] }\nb = { \"z\": uint }\nf = { \"w\": uint }\n")
    // only the record of the cycle delegates to its pivot's walks; the alternative that holds none and the acyclic
    // record derive them, and only the pivot has walks
    expect
      .same(Right(List("A")), out.map("final case class (\\w+)\\([^)]*\\) \\{".r.findAllMatchIn(_).map(_.group(1)).toList))
      .and(expect.same(Right(1), out.map("override def equals".r.findAllIn(_).size)))
      .and(
        expect(
          out.exists(_.contains("      case b: A => _root_.p.t.E.same(this, b)\n")),
          "its equality is the pivot's, named in full, from the root"
        )
      )
      .and(expect(out.exists(_.contains("  override def hashCode: Int = _root_.p.t.E.hashed(this)\n")), "its hash"))
      .and(expect(out.exists(_.contains("  override def toString: String = _root_.p.t.E.rendered(this)\n")), "its rendering"))
      .and(expect(out.exists(_.contains("final case class B(z: BigInt)\n")), "an alternative that holds none derives them"))
      .and(expect(out.exists(_.contains("final case class F(w: BigInt)\n")), "an acyclic record too"))
      // visible to every generated module, whose records a choice may hold
      .and(expect.same(Right(List("E")), out.map("private\\[p\\] def same\\(a: (\\w+),".r.findAllMatchIn(_).map(_.group(1)).toList)))
  }

  test("Scala's equality checks a node's fields and shape, the cheap first, before it takes the nodes it holds") {
    // a uint is a caller's BigInt, of any size until it is encoded: compared with the contents, after every length
    val out = gen("n = { \"label\": text, \"w\": uint, \"i\": 0..255, ? \"next\": n, \"kids\": [* n], \"v\": any }\n")
    val w = "xyz.kd5ujc.core.canonical.Walks"
    val matched =
      s"""    scala.Option.when(
        |      $w.size(a.label) == $w.size(b.label) &&
        |        a.i == b.i &&
        |        $w.presence(a.next) == $w.presence(b.next) &&
        |        $w.size(a.kids) == $w.size(b.kids) &&
        |        a.label == b.label &&
        |        a.w == b.w &&
        |        a.v == b.v
        |    )(
        |      $w.both(a.next, b.next) ++
        |      $w.zipped(a.kids, b.kids)
        |    )
        |""".stripMargin
    expect(out.exists(_.contains(matched)), out.fold(_.toString, identity))
  }

  test("Scala refuses a cycle its walks cannot keep a stack of, as a typed refusal") {
    def refused(rule: String, rules: String*) =
      Left(
        GenError.Unsupported(
          rule,
          UnsupportedFeature.OutsideProfile(
            ProfileRefusal.ForLanguage(Language.Scala, ProfileRefusal.RecursionThroughSeveral(rules.toVector.map(QName("t", _))))
          )
        )
      )
    expect
      .same(refused("t:a", "a", "b"), gen("a = { ? \"b\": b }\nb = { ? \"a\": a }\n"))
      .and(
        expect.same(
          refused("t:a", "a", "b", "u"),
          gen("a = { \"b\": b, \"u\": u, \"l\": [* a] }\nb = { ? \"a\": a }\nu = a / c\nc = { \"z\": uint }\n")
        )
      )
  }

  test("Scala refuses an alias that reaches itself through aliases alone, which names no type, as Rust and Go do") {
    def refused(rule: String, alias: String) =
      Left(
        GenError.Unsupported(
          rule,
          UnsupportedFeature.OutsideProfile(ProfileRefusal.ForLanguage(Language.Scala, ProfileRefusal.AliasCycle(QName("t", alias))))
        )
      )
    expect
      .same(refused("t:b", "a"), gen("a = [* b]\nb = [* a]\n"))
      .and(expect.same(refused("t:b", "a"), gen("a = { * text => b }\nb = [* a]\nr = { \"a\": a }\n")))
      // a record between them breaks the cycle: each alias names a type
      .and(expect(gen("a = [* b]\nb = [* r]\nr = { \"a\": a }\n").isRight, "an alias cycle through a record is generated"))
  }

  test("a record's built field codecs are built once, by its companion; a codec the core holds is named as it is") {
    val companion =
      "object R {\n" +
      "  private lazy val field_a: Codec[Int] = Codec.intIn(0, 9)\n" +
      "  private lazy val field_c: Codec[S] = Codec.defer(S.codec)\n" +
      "  private lazy val field_type: Codec[Vector[String]] = Codec.vector(Codec.text, 0, None)\n" +
      "  lazy val codec: Codec[R] = Codec.leveled(\n" +
      "    (a, level) =>\n" +
      "      Codec.record(level)(inner => List(\n" +
      "        Codec.field(\"a\", field_a, a.a, inner),\n" +
      "        Codec.field(\"b\", Codec.text, a.b, inner),\n" +
      "        Codec.optionalField(\"c\", field_c, a.c, inner),\n" +
      "        Codec.field(\"d\", Codec.any, a.d, inner),\n" +
      "        Codec.field(\"type\", field_type, a.`type`, inner)\n" +
      "      )),\n" +
      "    CanonicalDecoder.record(Set(\"a\", \"b\", \"c\", \"d\", \"type\")) { fields$ =>\n" +
      "      for {\n" +
      "        a <- fields$.required(\"a\")(using field_a.decoder)\n" +
      "        b <- fields$.required(\"b\")(using Codec.text.decoder)\n" +
      "        c <- fields$.optional(\"c\")(using field_c.decoder)\n" +
      "        d <- fields$.required(\"d\")(using Codec.any.decoder)\n" +
      "        `type` <- fields$.required(\"type\")(using field_type.decoder)\n" +
      "      } yield R(a, b, c, d, `type`)\n" +
      "    }\n" +
      "  )\n"
    val out = gen("r = { \"a\": uint .le 9, \"b\": text, ? \"c\": s, \"d\": any, \"type\": [* text] }\ns = { \"x\": text }\n")
    expect(out.exists(_.contains(companion)), out.map(identity).fixtureAt("the generated sources"))
      .and(expect(out.exists(_.contains("object S {\n  lazy val codec: Codec[S] = Codec.leveled(")), "a record of held codecs builds none"))
  }
}
