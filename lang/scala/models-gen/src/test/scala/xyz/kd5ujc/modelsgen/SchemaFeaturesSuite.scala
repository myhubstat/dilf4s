package xyz.kd5ujc.modelsgen

import cats.syntax.all._

import xyz.kd5ujc.test.fixtureAt

import weaver.{Expectations, FunSuite}

/**
 * The emitter features the codec and JLVM error families need, in every language: comments carried into the generated
 * documentation, closed choices of named texts (the JLVM's operations), error families nested in error families, and
 * error integers wider than the SDK's sizes.
 */
object SchemaFeaturesSuite extends FunSuite {

  private final case class Out(scala: String, rust: String, ts: String)

  private def gen(cddl: String): Either[GenError, Out] =
    (
      Main.generate(Vector("t" -> cddl), "p").map(_.foldMap(_._2)),
      SdkSources.generate(Vector("t" -> cddl)).map(s => (s.rust.toMap.getOrElse("t.rs", ""), s.typescript.toMap.getOrElse("t.ts", "")))
    ).mapN { case (scala, (rust, ts)) => Out(scala, rust, ts) }

  /** The sources of module `module`, in Scala, Rust and TypeScript, from `modules` generated together. */
  private def genModules(module: String, modules: (String, String)*): Either[GenError, Out] =
    (
      Main.generate(modules.toVector, "p").map(_.toMap.getOrElse(module, "")),
      SdkSources
        .generate(modules.toVector)
        .map(s =>
          (
            s.rust.toMap.getOrElse(s"${CanonicalEmitter.packageSegment(module)}.rs", ""),
            s.typescript.toMap.getOrElse(s"${CanonicalEmitter.packageSegment(module)}.ts", "")
          )
        )
    ).mapN { case (scala, (rust, ts)) => Out(scala, rust, ts) }

  /** The profile refusal of `modules` with the rule it names: Scala's, when the SDKs refuse them the same way. */
  private def refusal(modules: (String, String)*): Option[(String, ProfileRefusal)] = {
    def of(e: Either[GenError, ?]) =
      e.swap.toOption.collect { case GenError.Unsupported(rule, UnsupportedFeature.OutsideProfile(r)) => rule -> r }
    val scala = of(Main.generate(modules.toVector, "p"))
    scala.filter(_ => scala == of(SdkSources.generate(modules.toVector)))
  }

  private def outside(e: Either[GenError, ?]): Boolean =
    e.swap.exists { case GenError.Unsupported(_, UnsupportedFeature.OutsideProfile(_)) => true; case _ => false }

  /** Refused by the shared profile, so by every language. */
  private def refused(cddl: String): Boolean =
    outside(Main.generate(Vector("t" -> cddl), "p")) && outside(SdkSources.generate(Vector("t" -> cddl)))

  private def has(out: Either[GenError, Out], language: Out => String, text: String): Expectations =
    expect(
      out.exists(o => language(o).contains(text)),
      out.map(o => s"missing:\n$text\nin:\n${language(o)}").fixtureAt("the generated sources")
    )

  private def lacks(out: Either[GenError, Out], text: String): Expectations = {
    val o = out.fixtureAt("the generated sources")
    expect(!o.scala.contains(text) && !o.rust.contains(text) && !o.ts.contains(text), s"$text is documented somewhere")
  }

  private val documented =
    "; A file header, which a blank line separates from the first rule.\n" +
    "\n" +
    "; A family */ of refusals.\n" +
    "e = {\n" +
    "  ; The first kind.\n" +
    "  \"kind\": \"A\",\n" +
    "  ; Its [size].\n" +
    "  \"n\": uint .le 10 //\n" +
    "  \"kind\": \"B\"\n" +
    "}\n" +
    "\n" +
    "e-kind = \"A\" / \"B\"\n" +
    "\n" +
    "; A record.\n" +
    "r = {\n" +
    "  ; The x entry, documented.\n" +
    "  \"x\": uint,\n" +
    "  \"y\": text, ; after the entry, so not its documentation\n" +
    "}\n"

  test("a comment directly above a rule, a kind or a field is its documentation in every language") {
    val out = gen(documented)
    has(
      out,
      _.scala,
      "/**\n * `e` (`shared/schemas/t.cddl`): an error family, by kind ([[EKind]]).\n *\n * A family *\\/ of refusals.\n */\nsealed trait E"
    )
      .and(has(out, _.scala, "  /**\n   * The first kind.\n   *\n   * @param n Its [size].\n   */\n  final case class A(n: Int)"))
      .and(has(out, _.scala, "/**\n * A record.\n *\n * @param x The x entry, documented.\n */\nfinal case class R(x: BigInt, y: String)"))
      .and(
        has(out, _.rust, "/// `e` (`shared/schemas/t.cddl`). An error family: its kinds are [`EKind`].\n///\n/// A family */ of refusals.")
      )
      .and(has(out, _.rust, "    /// The first kind.\n    A {\n        /// Its \\[size\\].\n        n: u32,"))
      .and(has(out, _.rust, "    /// The kind `B`.\n    B,"))
      .and(has(out, _.rust, "    /// The x entry, documented.\n    pub x: u64,\n    /// The `y` entry.\n    pub y: String,"))
      .and(
        has(
          out,
          _.ts,
          " * A family *\\/ of refusals.\n */\nexport type E =\n  /** The first kind. */\n  | {\n      readonly kind: \"A\";\n      /** Its [size]. */\n      readonly n: number;\n    }\n  | { readonly kind: \"B\" };"
        )
      )
      .and(has(out, _.ts, "export interface R {\n  /** The x entry, documented. */\n  readonly x: bigint;\n  readonly y: string;\n}"))
      .and(lacks(out, "file header"))
      .and(lacks(out, "after the entry"))
  }

  test("a comment's own delimiters never open or close a generated comment: Scala's comments nest") {
    val cddl =
      "; Paths under data/* and a /* block */ example, closed */ early.\n" +
      "r = {\n  ; Each of data/** too.\n  \"x\": uint,\n}\n" +
      "e-kind = \"A\" / \"B\"\n" +
      "e = {\n  ; Kind data/*.\n  \"kind\": \"A\" //\n  \"kind\": \"B\"\n}\n" +
      "o = o-a / o-b\n; Member data/*.\no-a = \"a\"\no-b = \"b\"\n"
    val out = gen(cddl)
    // every comment the generated Scala opens is closed once: no opener or closer inside the prose
    def balanced(s: String) = "/\\*".r.findAllMatchIn(s).size == "\\*/".r.findAllMatchIn(s).size
    expect(out.exists(o => balanced(o.scala)), out.map(_.scala).fixtureAt("the generated sources"))
      .and(has(out, _.scala, "Paths under data/&#42; and a /&#42; block *\\/ example, closed *\\/ early."))
      // TypeScript's comments do not nest: only the closer is escaped
      .and(has(out, _.ts, "Paths under data/* and a /* block *\\/ example, closed *\\/ early."))
  }

  test("CddlParser.docs takes the comment block directly above a line's first token, and nothing else") {
    val text = ";# import a as b\n; one\n;two\n  x = 1 ; trailing\ny = 2\n\n; apart\n\nz = 3\n"
    expect
      .same(Vector("one", "two"), CddlParser.docs(text, text.indexOf("x =")))
      .and(expect.same(Vector.empty[String], CddlParser.docs(text, text.indexOf("1 ;"))))
      .and(expect.same(Vector.empty[String], CddlParser.docs(text, text.indexOf("y ="))))
      .and(expect.same(Vector.empty[String], CddlParser.docs(text, text.indexOf("z ="))))
  }

  private val ops =
    "; An operation.\n" +
    "op = op-not / op-strict-eq / op-sha3_256 / op-some\n" +
    "\n" +
    "; Negation.\n" +
    "op-not = \"!\"\n" +
    "op-strict-eq = \"===\"\n" +
    "op-sha3_256 = \"sha3_256\"\n" +
    "op-some = \"some\"\n" +
    "site = op / \"var\"\n" +
    "call = { \"op\": op, \"at\": site }\n"

  test("a choice of rules of one text literal is a closed type named by its rules, written as its texts") {
    val out = gen(ops)
    has(
      out,
      _.scala,
      "/** An operation. */\nenum Op(val wire: String) {\n  /** Negation. */\n  case Not extends Op(\"!\")\n  case StrictEq extends Op(\"===\")"
    )
      .and(has(out, _.scala, "  case Sha3_256 extends Op(\"sha3_256\")\n  case Some extends Op(\"some\")"))
      .and(has(out, _.scala, "def fromWire(wire: String): Option[Op] = byWire.get(wire)"))
      .and(has(out, _.scala, "List((\"!\", Op.Not), (\"===\", Op.StrictEq), (\"sha3_256\", Op.Sha3_256), (\"some\", Op.Some))"))
      .and(has(out, _.scala, "type Site = p.t.Op | Site.Literal"))
      .and(has(out, _.scala, "val values: Vector[Site] = Vector(Site.Var, p.t.Op.Not, p.t.Op.StrictEq, p.t.Op.Sha3_256, p.t.Op.Some)"))
      .and(has(out, _.scala, "final case class Call(op: Op, at: Site)"))
      .and(
        has(
          out,
          _.rust,
          "#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]\npub enum Op {\n    /// Negation.\n    Not,\n    /// The text `===`.\n    StrictEq,"
        )
      )
      .and(has(out, _.rust, "pub const ALL: [Self; 4] = [Self::Not, Self::StrictEq, Self::Sha3_256, Self::Some];"))
      .and(has(out, _.rust, "            Self::Sha3_256 => \"sha3_256\","))
      .and(has(out, _.rust, "            \"!\" => Some(Self::Not),"))
      .and(
        has(
          out,
          _.rust,
          "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\npub enum Site {\n    /// The text `var`.\n    Var,\n    /// A [`Op`].\n    Op(Op),\n}"
        )
      )
      .and(has(out, _.rust, "            1 => Ok(Self::Op(Op::Not)),"))
      .and(has(out, _.rust, "            _ => Ok(Self::Op(Op::Some)),"))
      .and(has(out, _.rust, "            Self::Var => f.write_str(\"var\"),\n            Self::Op(a) => core::fmt::Display::fmt(a, f),"))
      .and(has(out, _.ts, "export type Op =\n  /** Negation. */\n  | \"!\"\n  | \"===\"\n  | \"sha3_256\"\n  | \"some\";"))
      .and(has(out, _.ts, "export type Site = \"var\" | Op;"))
      .and(expect(gen(ops).exists(o => !o.rust.contains("OP_NOT") && !o.scala.contains("OpNot")), "a member's own rule is not emitted"))
  }

  test("a choice of named texts is checked in every language") {
    expect(refused("x = a / \"b\"\na = \"a\"\n"), "a member mixed with a text")
      .and(expect(refused("x = a / r\na = \"a\"\nr = { \"k\": uint }\n"), "a member mixed with a record"))
      .and(expect(refused("x = p-a / p-b\np-a = \"!\"\np-b = \"!\"\n"), "a text twice"))
      .and(expect(refused("x = p-1 / p-2\np-1 = \"a\"\np-2 = \"b\"\n"), "a member with no identifier form"))
      .and(
        expect(
          Main.generate(Vector("t" -> "x = p-a-b / p-a--b\np-a-b = \"a\"\np-a--b = \"b\"\n"), "p").swap.exists {
            case GenError.NameClash(_, _, _) => true
            case _                           => false
          },
          "two members named alike"
        )
      )
  }

  private val nested =
    "inner-kind = \"X\" / \"Y\"\n" +
    "inner = { \"kind\": \"X\", \"n\": uint .le 5 // \"kind\": \"Y\" }\n" +
    "outer-kind = \"P\" / \"Q\"\n" +
    "outer = { \"kind\": \"P\", \"cause\": inner // \"kind\": \"Q\", ? \"maybe\": inner, \"tag\": uint }\n"

  test("an error kind uses its rule-named member, even when it differs from its wire text") {
    val out =
      gen("e-kind = e-kind-alpha / e-kind-beta\ne-kind-alpha = \"B\"\ne-kind-beta = \"A\"\ne = { \"kind\": \"B\" // \"kind\": \"A\" }")
    has(out, _.scala, "case object B extends E {\n    def kind: EKind = EKind.Alpha")
      .and(has(out, _.scala, "case object A extends E {\n    def kind: EKind = EKind.Beta"))
      .and(has(out, _.rust, "Self::B => EKind::Alpha"))
      .and(has(out, _.rust, "Self::A => EKind::Beta"))
  }

  test("an error family's field may hold another error family, never itself; a wide integer stays exact") {
    val out = gen(nested)
    has(out, _.scala, "final case class P(cause: p.t.Inner) extends Outer")
      .and(has(out, _.scala, "final case class Q(maybe: Option[p.t.Inner], tag: BigInt) extends Outer"))
      .and(has(out, _.scala, "  private lazy val field_P_cause: Codec[p.t.Inner] = Codec.defer(p.t.Inner.codec)\n"))
      .and(has(out, _.scala, "Codec.field(\"cause\", field_P_cause, a.cause, inner)"))
      .and(has(out, _.rust, "        cause: Inner,"))
      .and(has(out, _.rust, "Self::P { cause: a0 } => write!(f, \"P (cause: {a0})\"),"))
      .and(has(out, _.ts, "| { readonly kind: \"P\"; readonly cause: Inner }"))
      .and(has(out, _.ts, "| { readonly kind: \"Q\"; readonly maybe?: Inner; readonly tag: bigint }"))
      .and(has(out, _.ts, "| { readonly kind: \"X\"; readonly n: number }"))
      .and(expect(refused("a-kind = \"A\" / \"Z\"\na = { \"kind\": \"A\", \"a\": a // \"kind\": \"Z\" }\n"), "a family holding itself"))
      .and(
        expect(
          refused(
            "a-kind = \"A\" / \"Z\"\na = { \"kind\": \"A\", \"b\": b // \"kind\": \"Z\" }\n" +
            "b-kind = \"B\" / \"W\"\nb = { \"kind\": \"B\", \"a\": a // \"kind\": \"W\" }\n"
          ),
          "two families holding each other"
        )
      )
      .and(
        expect.same(
          Some("t:r"  -> ProfileRefusal.ErrorFamilyInField(QName("t", "inner"))),
          refusal("t" -> (nested + "r = { \"e\": inner }\n"))
        )
      )
  }

  private val bounded =
    "k = \"x\" / \"y\"\n" +
    "e-kind = \"A\" / \"B\"\n" +
    "e = { \"kind\": \"A\", \"ks\": [1*3 k], ? \"ns\": [0*2 uint .le 7] // \"kind\": \"B\", \"ps\": [0*2 preview] }\n" +
    "preview = { \"head\": text, \"length\": uint .le 9007199254740991 }\n"

  test("an error's array with a finite maximum is a collection in every language (G1); an unbounded one is refused") {
    val out = gen(bounded)
    def family(field: String) = "k = \"x\" / \"y\"\ne-kind = \"A\" / \"B\"\ne = { \"kind\": \"A\", " + field + " // \"kind\": \"B\" }\n"
    has(out, _.scala, "final case class A(ks: Vector[p.t.K], ns: Option[Vector[Int]]) extends E")
      .and(has(out, _.scala, "  private lazy val field_A_ks: Codec[Vector[p.t.K]] = Codec.vector(Codec.defer(p.t.K.codec), 1, Some(3))\n"))
      .and(has(out, _.scala, "Codec.field(\"ks\", field_A_ks, a.ks, inner)"))
      .and(has(out, _.scala, "final case class B(ps: Vector[xyz.kd5ujc.core.canonical.Preview]) extends E"))
      .and(has(out, _.rust, "        ks: Vec<K>,"))
      .and(has(out, _.rust, "        ns: Option<Vec<u32>>,"))
      .and(has(out, _.rust, "Self::A { ks: a0, ns: a1 } => write!(f, \"A (ks: {a0:?}, ns: {a1:?})\"),"))
      .and(has(out, _.rust, "c::field(\"ps\", &c::VecOf { element: c::Previewed, min: 0, max: Some(2) }, a0, inner)?,"))
      .and(has(out, _.ts, "| { readonly kind: \"A\"; readonly ks: readonly K[]; readonly ns?: readonly number[] }"))
      .and(has(out, _.ts, "ns: c.optional(\"ns\", c.vector(c.safeInteger(0n, 7n), 0, 2))"))
      .and(has(out, _.ts, "ps: c.required(\"ps\", c.vector(c.preview, 0, 2))"))
      .and(has(out, _.ts, "import type { Preview } from \"../preview.js\";"))
      .and(
        has(
          gen(family("\"one\": [1*1 k], \"opt\": [0*1 k], \"bare\": [k], \"maybe\": [? k]")),
          _.scala,
          "final case class A(one: Vector[p.t.K], opt: Vector[p.t.K], bare: Vector[p.t.K], maybe: Vector[p.t.K]) extends E"
        )
      )
      .and(expect.same(Some("t:e" -> ProfileRefusal.UnboundedErrorArray), refusal("t" -> family("\"ks\": [* k]"))))
      .and(expect.same(Some("t:e" -> ProfileRefusal.UnboundedErrorArray), refusal("t" -> family("\"ks\": [+ k]"))))
      .and(expect.same(Some("t:e" -> ProfileRefusal.UnboundedErrorArray), refusal("t" -> family("\"ks\": [1* k]"))))
      .and(
        expect.same(
          Some("t:a"  -> ProfileRefusal.NestedError(QName("t", "a"), QName("t", "a"))),
          refusal("t" -> "a-kind = \"A\" / \"Z\"\na = { \"kind\": \"A\", \"xs\": [0*2 a] // \"kind\": \"Z\" }\n")
        )
      )
      .and(
        expect.same(
          // a vector schema may alias a family, so a cycle may run through aliases
          Some("t-vectors:a" -> ProfileRefusal.NestedError(QName("t-vectors", "b"), QName("t-vectors", "a"))),
          refusal(
            "t-vectors" -> ("a-kind = \"A\" / \"Z\"\na = { \"kind\": \"A\", \"xs\": [0*2 b-alias] // \"kind\": \"Z\" }\nb-alias = b\n" +
            "b-kind = \"B\" / \"W\"\nb = { \"kind\": \"B\", \"ys\": a-items // \"kind\": \"W\" }\na-items = [0*2 a-alias]\na-alias = a\n")
          )
        )
      )
  }

  private val failure =
    "failure-kind = \"Bad\" / \"Gone\"\n" +
    "failure = { \"kind\": \"Bad\", \"n\": uint .le 5, ? \"p\": preview, \"h\": text .regexp \"([0-9a-f]{2})*\" // \"kind\": \"Gone\" }\n" +
    "preview = { \"head\": text, \"length\": uint .le 9007199254740991 }\n"

  test("only a vector schema holds a family in a wire type, through any other schema's rules too") {
    val row = failure + "row = { \"error\": failure, \"errors\": [0*2 failure], \"named\": { * text => failure } }\n"
    val out = genModules("t-vectors", "t-vectors" -> row)
    def through(b: String) = refusal("a-vectors" -> row, "b" -> s";# import a-vectors as v\n$b")
    val reached = ProfileRefusal.ErrorFamilyReached(QName("a-vectors", "failure"))
    has(out, _.scala, "final case class Row(error: Failure, errors: Vector[Failure], named: CanonicalEntries[Failure])")
      .and(has(out, _.scala, "  private lazy val field_error: Codec[Failure] = Codec.defer(Failure.codec)\n"))
      .and(has(out, _.scala, "Codec.field(\"error\", field_error, a.error, inner)"))
      .and(has(out, _.rust, "    pub error: Failure,"))
      .and(has(out, _.rust, "c::field(\"error\", &c::ModelOf::<Failure>::NEW, &self.error, inner)?,"))
      .and(has(out, _.ts, "  error: c.required(\"error\", c.defer(() => Failure)),"))
      .and(expect.same(Some("t:row" -> ProfileRefusal.ErrorFamilyInField(QName("t", "failure"))), refusal("t" -> row)))
      .and(expect.same(Some("b:wrap" -> reached), through("wrap = { \"row\": v.row }\n")))
      .and(expect.same(Some("b:again" -> reached), through("again = [* v.row]\n")))
      .and(expect.same(Some("b:either" -> reached), through("either = v.row / \"none\"\n")))
      .and(
        expect.same(
          Some("t-vectors:failure" -> ProfileRefusal.NonMapAlternative),
          refusal("t-vectors"      -> (failure + "outcome = \"accepted\" / failure\n"))
        )
      )
  }

  test("G2: the profile refuses free text in an error family at any depth, by the family, kind and field holding it") {
    val inner = "inner-kind = \"I\" / \"J\"\ninner = { \"kind\": \"I\", \"why\": why // \"kind\": \"J\" }\nwhy = text .size (0..10)\n"
    val outer = "outer-kind = \"O\" / \"P\"\nouter = { \"kind\": \"O\", \"n\": uint // \"kind\": \"P\", \"cause\": inner }\n"
    def family(field: String) = "e-kind = \"A\" / \"B\"\ne = { \"kind\": \"A\" // \"kind\": \"B\", " + field + " }\n"
    def text(rule:    String, kind: String, field: String) = Some(rule -> ProfileRefusal.FreeTextInError(kind, field))
    expect
      .same(text("t:e", "B", "what"), refusal("t" -> family("\"what\": text")))
      .and(expect.same(text("t:e", "B", "what"), refusal("t" -> family("? \"what\": tstr"))))
      .and(expect.same(text("t:e", "B", "what"), refusal("t" -> family("\"what\": text .size (0..8)"))))
      .and(expect.same(text("t:e", "B", "ws"), refusal("t" -> family("\"ws\": [0*2 text]"))))
      .and(expect.same(text("t:e", "B", "ws"), refusal("t" -> (family("\"ws\": words") + "words = [0*2 word]\nword = text\n"))))
      // a nested family holding it is refused itself, in any schema, a vector schema's too
      .and(expect.same(text("t:inner", "I", "why"), refusal("t" -> (inner + outer))))
      .and(expect.same(text("t-vectors:inner", "I", "why"), refusal("t-vectors" -> (inner + outer + "row = { \"e\": outer }\n"))))
      .and(expect.same(text("t:e", "Only", "what"), refusal("t" -> "e-kind = \"Only\"\ne = { \"kind\": \"Only\", \"what\": text }\n")))
      .and(
        expect(
          genModules("t-vectors", "t-vectors" -> (failure + "row = { \"e\": failure }\n")).isRight,
          "a preview and a pattern are no free text"
        )
      )
      .and(expect(gen("r = { \"what\": text }\nw = [* text]\n").isRight, "a record or an array outside an error holds text"))
  }

  private val one =
    "; A warning.\n" +
    "w = {\n  ; Its only kind.\n  \"kind\": \"Only\",\n  \"p\": preview,\n  \"n\": uint .le 9\n}\n" +
    "w-kind = \"Only\"\n" +
    "preview = { \"head\": text, \"length\": uint .le 9007199254740991 }\n"

  test("a family of one kind: one kind-led map beside a kind rule of its one literal, in every language (GAP-18)") {
    val out = gen(one)
    has(out, _.scala, "sealed trait W extends Product with Serializable {")
      .and(
        has(
          out,
          _.scala,
          "  final case class Only(p: xyz.kd5ujc.core.canonical.Preview, n: Int) extends W {\n    def kind: WKind = WKind.Only"
        )
      )
      .and(has(out, _.scala, "enum WKind(val wire: String) {\n  case Only extends WKind(\"Only\")"))
      .and(has(out, _.scala, "      \"Only\" -> xyz.kd5ujc.core.canonical.CanonicalDecoder.record[W](Set(\"kind\", \"p\", \"n\"))"))
      .and(has(out, _.rust, "pub enum W {\n    /// Its only kind.\n    Only {"))
      .and(has(out, _.rust, "            Self::Only { .. } => WKind::Only,"))
      .and(
        has(
          out,
          _.rust,
          "        c::kind_of(value, &[\"Only\"])?;\n        let fields = c::Fields::of(value, &[\"kind\", \"p\", \"n\"])?;\n" +
          "        let f0 = fields.required(\"p\", &c::Previewed)?;\n        let f1 = fields.required(\"n\", &c::U32In { lo: 0, hi: 9 })?;\n" +
          "        Ok(Self::Only { p: f0, n: f1 })\n    }"
        )
      )
      .and(has(out, _.rust, "pub enum WKind {\n    /// The text `Only`.\n    Only,\n}"))
      .and(has(out, _.rust, "        c::select_alternative(value, &[], &[\"Only\"])?;\n        Ok(Self::Only)\n    }"))
      .and(has(out, _.rust, "    pub const ALL: [Self; 1] = [Self::Only];"))
      .and(
        has(
          out,
          _.ts,
          " */\nexport type W =\n  /** Its only kind. */\n  | { readonly kind: \"Only\"; readonly p: Preview; readonly n: number };"
        )
      )
      .and(has(out, _.ts, "export const W: c.Codec<W> = c.family<W>(\"W\", {\n  Only: c.record<Extract<W, { readonly kind: \"Only\" }>>"))
      .and(has(out, _.ts, "export type WKind = \"Only\";"))
      .and(
        expect(
          out.exists(o => !o.rust.contains("match c::kind_of") && !o.rust.contains("match c::select_alternative")),
          "no one-armed match"
        )
      )
  }

  test("a family of one kind is held as any family is; without its kind rule, its map is a record") {
    val held = genModules(
      "t-vectors",
      "t-vectors" -> (one + "row = { \"warnings\": [* w], \"k\": w-kind, \"o\": outcome }\noutcome = \"fine\" / w-kind\n")
    )
    val record = gen("w = { \"kind\": \"Only\", \"n\": uint }\n")
    has(held, _.scala, "final case class Row(warnings: Vector[W], k: WKind, o: Outcome)")
      .and(has(held, _.rust, "    pub warnings: Vec<W>,\n"))
      .and(has(held, _.rust, "    /// A [`WKind`].\n    WKind(WKind),"))
      .and(has(held, _.ts, "export type Outcome = \"fine\" | WKind;"))
      .and(has(record, _.scala, "final case class W(kind: \"Only\", n: BigInt)"))
      .and(has(record, _.rust, "pub struct W {\n    /// The `n` entry.\n    pub n: u64,\n}"))
      .and(
        expect.same(
          Some("t:w"  -> ProfileRefusal.ErrorKindOrder(QName("t", "w-kind"), Vector("Only"), Some(Vector("Other")))),
          refusal("t" -> "w = { \"kind\": \"Only\" }\nw-kind = \"Other\"\n")
        )
      )
      .and(
        expect
          .same(Some("t:w" -> ProfileRefusal.InvalidErrorKind("only")), refusal("t" -> "w = { \"kind\": \"only\" }\nw-kind = \"only\"\n"))
      )
      .and(expect(refused("w = { \"kind\": text }\nw-kind = \"Only\"\n"), "a kind that is not a literal"))
      .and(
        expect.same(
          Some("t:w"  -> ProfileRefusal.ErrorFamilyInField(QName("t", "e"))),
          refusal("t" -> "e = { \"kind\": \"Only\" }\ne-kind = \"Only\"\nw = { \"e\": e }\n")
        )
      )
      // a family is no record, of one kind too: no choice holds it as an alternative, in Scala or the SDKs
      .and(
        expect.same(
          Some("t-vectors:w"  -> ProfileRefusal.NonMapAlternative),
          refusal("t-vectors" -> (one + "r = { \"n\": uint }\nu = w / r\n"))
        )
      )
  }

  test("an error field's array holds its integers alike through an alias and inline (TypeScript numbers)") {
    val out = gen(
      "e-kind = \"A\" / \"B\"\ne = { \"kind\": \"A\", \"c\": counts // \"kind\": \"B\", \"d\": [0*2 uint .le 9007199254740991] }\n" +
      "counts = [0*2 uint .le 9007199254740991]\n"
    )
    has(out, _.ts, "readonly c: readonly number[]")
      .and(has(out, _.ts, "readonly d: readonly number[]"))
      .and(has(out, _.ts, "c: c.required(\"c\", c.vector(c.safeInteger(0n, 9007199254740991n), 0, 2))"))
      .and(has(out, _.ts, "d: c.required(\"d\", c.vector(c.safeInteger(0n, 9007199254740991n), 0, 2))"))
  }

  test("a family's kinds named by rules of one text each have their positions in Rust, as Python's CLASSES order") {
    val out = gen("e = { \"kind\": \"A\" // \"kind\": \"B\" }\ne-kind = e-a / e-b\ne-a = \"A\"\ne-b = \"B\"\n")
    has(out, _.rust, "pub enum EKind {")
      .and(has(out, _.rust, "    pub const ALL: [Self; 2] = [Self::A, Self::B];"))
      .and(
        has(
          out,
          _.rust,
          "    pub const fn index(self) -> usize {\n        match self {\n            Self::A => 0,\n            Self::B => 1,\n"
        )
      )
  }

  test("Scala names a family's core types in full, so a kind may be named like one; other reserved names stay refused") {
    val out = gen("x-kind = \"Canonical\" / \"Other\"\nx = { \"kind\": \"Canonical\", \"n\": uint .le 3 // \"kind\": \"Other\" }\n")
    has(out, _.scala, "final case class Canonical(n: Int) extends X")
      .and(has(out, _.scala, "  given xyz.kd5ujc.core.canonical.Canonical[X] = codec.canonical"))
      .and(has(out, _.scala, "      case a: X.Canonical =>"))
      .and(has(out, _.scala, "import xyz.kd5ujc.core.canonical.{Codec}\n"))
      .and(
        expect(
          Main
            .generate(Vector("t" -> "x-kind = \"String\" / \"Other\"\nx = { \"kind\": \"String\" // \"kind\": \"Other\" }\n"), "p")
            .swap
            .exists {
              case GenError.ReservedName("t:x", Language.Scala, "String") => true
              case _                                                      => false
            },
          "a kind named String"
        )
      )
  }

  test("Rust lifts a family into the one kind that is only that family; never two kinds' family, or an optional one") {
    val out = gen(nested)
    val twice = gen(
      "inner-kind = \"X\" / \"Y\"\ninner = { \"kind\": \"X\" // \"kind\": \"Y\" }\n" +
      "outer-kind = \"P\" / \"Q\"\nouter = { \"kind\": \"P\", \"a\": inner // \"kind\": \"Q\", \"b\": inner }\n"
    )
    has(out, _.rust, "impl From<Inner> for Outer {\n    fn from(cause: Inner) -> Self {\n        Self::P { cause }\n    }\n}")
      .and(expect(out.exists(_.rust.split("impl From<").length == 2), "one conversion: Q's inner is optional"))
      .and(expect(twice.exists(o => !o.rust.contains("impl From<")), "two kinds wrap inner: no conversion picks one"))
  }

  test("an error family has exactly one \"kind\", a literal") {
    expect(refused("e-kind = \"A\" / \"B\"\ne = { \"kind\": text // \"kind\": \"B\" }\n"), "a kind that is not a literal")
      .and(expect(refused("e-kind = \"A\" / \"B\"\ne = { \"kind\": \"A\", ? \"kind\": text // \"kind\": \"B\" }\n"), "a second kind"))
  }
}
