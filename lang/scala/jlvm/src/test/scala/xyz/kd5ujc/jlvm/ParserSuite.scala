package xyz.kd5ujc.jlvm

import cats.Show

import scala.collection.immutable.TreeMap

import xyz.kd5ujc.core.canonical.CanonicalError.NotJsonRepresentable
import xyz.kd5ujc.core.canonical.CanonicalJson.RenderError
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalValue, NotJson, Preview}
import xyz.kd5ujc.core.hash.Sha256
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.test.{fixture, fixtureAt}

import io.circe.Json
import org.scalacheck.Gen
import scodec.bits.hex
import weaver.scalacheck.Checkers
import weaver.{Expectations, SimpleIOSuite}

object ParserSuite extends SimpleIOSuite with Checkers {

  private def p(json: String) = Parser.parse(json).map(_.expr)
  private def int(i:  Int): Expr = Expr.Lit(CInt(i))
  private def text(s: String): Expr = Expr.Lit(CanonicalValue.text(s).fixture)

  pureTest("a number of more than 10,000 digits is refused before it is converted, as a literal or a path") {
    val most = "1" * 10000
    expect(p(s"""{"var": $most}""").isRight, "a 10,000-digit path is read")
      .and(expect(p(s"""{"+": [${"9" * 10000}, 1]}""").isLeft, "10,000 nines are past the integer bound (33219 bits)"))
      .and(expect(p(s"""{"+": [$most, 1]}""").isRight, "and a 10,000-digit literal"))
      .and(expect(p(s"""{"var": ${most}9}""").isLeft, "a 10,001-digit path is refused"))
      .and(expect(p(s"""{"+": [${most}9, 1]}""").isLeft, "and a 10,001-digit literal"))
      .and(expect(p(s"""{"var": 1e${"1" * 10001}}""").isLeft, "and a 10,001-digit exponent"))
  }

  pureTest("a refusal previews a 1 MiB name or path, never echoes it (conformance.md §8)") {
    val huge = "q" * (1 << 20)
    List(
      ("an unknown operation", s"""{"$huge": 1}""", JlvmError.Malformed(MalformedReason.UnknownOperation(Preview.of(huge)))),
      (
        "an empty path segment",
        s"""{"var": "$huge..x"}""",
        JlvmError.Malformed(MalformedReason.VarPath(PathRefusal.EmptyPathSegment(Preview.of(s"$huge..x"))))
      ),
      (
        "an empty binding name",
        s"""{"var": "$$.$huge"}""",
        JlvmError.Malformed(MalformedReason.VarPath(PathRefusal.EmptyBindingName(Preview.of(s"$$.$huge"))))
      ),
      // a binding name is not read until the program fits its size bound, which this one does not
      ("an unbindable name", s"""{"let": [[["$huge.x", 1]], 1]}""", JlvmError.Limit(LimitReason.ProgramSize(Program.MaxSize)))
    ).map {
      case (what, program, error) =>
        val refused = p(program)
        expect
          .same(Left(error), refused)
          .and(refused.left.toOption.fold(failure(s"$what is refused")) { e =>
            expect(e.message.length <= 1024, s"$what renders ${e.message.length} characters")
          })
    }.reduce(_ and _)
      // within the size bound, a name the let form cannot bind is refused when the program compiles, previewed
      .and {
        val name = "q" * 100000 + ".x"
        val compiled = Parser.parse(s"""{"let": [[["$name", 1]], 1]}""").flatMap(Compiled(_))
        expect
          .same(Left(JlvmError.Malformed(MalformedReason.BindingName(Preview.of(name)))), compiled.map(_ => ()))
          .and(expect(compiled.left.exists(_.message.length <= 1024), "the refusal renders within a bound"))
      }
  }

  pureTest("operations, arguments, arrays as data, and the null literal") {
    expect
      .same(Right(Expr.Apply(Op.Add, Vector(int(1), int(2)))), p("""{"+": [1, 2]}"""))
      .and(expect.same(Right(Expr.Apply(Op.Not, Vector(Expr.Lit(CBool(true))))), p("""{"!": true}""")))
      .and(expect.same(Right(Expr.Arr(Vector(text("a"), int(1), int(2)))), p("""["a", 1, 2]""")))
      .and(expect.same(Right(Expr.Lit(CNull)), p("null")))
      .and(expect.same(Right(Expr.Apply(Op.StartsWith, Vector(text("abc"), text("a")))), p("""{"startsWith": ["abc", "a"]}""")))
  }

  pureTest("an array headed by a call's name is rejected, naming the call form; data quotes it") {
    def message(e: Either[JlvmError, ?]) = e.left.toOption.map(_.message).getOrElse("")
    def call(name: JlvmError.CallName) = Left(JlvmError.Malformed(JlvmError.MalformedReason.ArrayCall(name)))
    expect
      .same(call(JlvmError.CallName.Operation(Op.Add, Preview.of("+"))), p("""["+", 1, 2]"""))
      .and(expect.same(call(JlvmError.CallName.Variable), p("""{"in": ["a", ["var", "x"]]}""")))
      .and(expect.same(call(JlvmError.CallName.Operation(Op.Get, Preview.of("getKey"))), p("""["getKey", 1]""")))
      .and(expect(message(p("""["+", 1, 2]""")).contains("""{"+": [...]}"""), "the message names the call form"))
      .and(
        expect.same(
          Right(Expr.Lit(CanonicalValue.array(Vector(CanonicalValue.text("+").fixture)).fixture)),
          p("""{"literal": ["+"]}""")
        )
      )
      .and(
        expect
          .same(Right(Expr.Arr(Vector(text("max"), Expr.Var(VarRef.Data(Vector("x")), None)))), p("""[{"literal": "max"}, {"var": "x"}]"""))
      )
      .and(expect(p("""{"var": [["values", "x"]]}""").isRight, "a computed path's segments are data"))
  }

  pureTest("let binding names are never code, even when they spell an operation's name") {
    val json = """{"let":[[["values",[1,2]],["max",3]],{"var":"$values"}]}"""
    expect(p(json).isRight, "binds values and max")
      .and(expect.same(Right(json), Parser.parse(json).flatMap(Parser.render)))
  }

  pureTest("an array headed by a call's name renders quoted, so it reads back as the same array") {
    val arr = Expr.Arr(Vector(text("max"), Expr.Var(VarRef.Data(Vector("x")), None)))
    val back = Program.from(arr).flatMap(Parser.render).flatMap(Parser.parse(_)).map(_.expr)
    expect.same(Right(arr), back)
  }

  pureTest("names that read like operations but are not are rejected, naming the operation to use") {
    def message(e: Either[JlvmError, ?]) = e.left.toOption.map(_.message).getOrElse("")
    // the removed names, written out here so that removing or renaming one fails this test
    val removed = List(
      "prove_dlog_verify"    -> JlvmError.RemovedOp.ProveDlog,
      "prove_dhtuple_verify" -> JlvmError.RemovedOp.ProveDhTuple,
      "mpt_verify"           -> JlvmError.RemovedOp.Mpt,
      "mpt_prefix_verify"    -> JlvmError.RemovedOp.MptPrefix,
      "smt_verify"           -> JlvmError.RemovedOp.Smt,
      "noop"                 -> JlvmError.RemovedOp.Noop
    )
    val exact = expect
      .same(JlvmError.RemovedOp.values.toList, removed.map(_._2))
      .and(expect.same(removed.map { case (name, op) => name -> op.hint }.toMap, Parser.Removed))
    removed.foldLeft(exact) {
      case (acc, (name, op)) =>
        val use = op.hint
        acc
          .and(expect.same(Left(JlvmError.Malformed(JlvmError.MalformedReason.RemovedOperation(op))), p(s"""{"$name": [1]}""")))
          .and(
            expect
              .same(Left(JlvmError.Malformed(JlvmError.MalformedReason.ArrayCall(JlvmError.CallName.Removed(op)))), p(s"""["$name", 1]"""))
          )
          .and(expect(message(p(s"""{"$name": [1]}""")).contains(s""""$name" is not an operation: $use"""), name))
          .and(expect(message(p(s"""["$name", 1]""")).contains(s""""$name" is not an operation: $use"""), s"an array headed by $name"))
    }
  }

  pureTest("var paths: data paths, $-bindings, defaults, integers") {
    expect
      .same(Right(Expr.Var(VarRef.Data(Vector("a", "b")), None)), p("""{"var": "a.b"}"""))
      .and(expect.same(Right(Expr.Var(VarRef.Bound("current", Vector("price")), None)), p("""{"var": "$current.price"}""")))
      .and(expect.same(Right(Expr.Var(VarRef.Data(Vector.empty), None)), p("""{"var": ""}""")))
      .and(expect.same(Right(Expr.Var(VarRef.Data(Vector("x")), Some(CInt(5)))), p("""{"var": ["x", 5]}""")))
      .and(expect.same(Right(Expr.Var(VarRef.Data(Vector("0")), None)), p("""{"var": 0}""")))
      .and(expect(p("""{"var": "a..b"}""").isLeft, "empty segment"))
      .and(expect(p("""{"var": "$"}""").isLeft, "empty binding name"))
  }

  pureTest("0x-hex strings are bytes; anything else stays text") {
    expect
      .same(Right(Expr.Lit(CBytes(hex"00ff"))), p("\"0x00ff\""))
      .and(expect.same(Right(Expr.Lit(CBytes(hex""))), p("\"0x\"")))
      .and(expect.same(Right(text("0x0")), p("\"0x0\"")))
      .and(expect.same(Right(text("0xAB")), p("\"0xAB\"")))
      .and(expect.same(Right(CBytes(hex"abcd")), JsonSurface.parse("\"0xabcd\"")))
      .and(expect.same(Right("\"0xabcd\""), JsonSurface.render(CBytes(hex"abcd"))))
  }

  pureTest("a shared value too heavy to render is refused from its weight, before it is converted") {
    // [$, $] applied 70 times: a weight that saturates, built in 70 steps; converting it whole would never end
    val dag = (1 to 70).foldLeft(CInt(1): CanonicalValue)((v, _) => CanonicalValue.array(Vector(v, v)).fixture)
    expect.same(
      Left(
        JlvmError.Malformed(
          MalformedReason.Render(
            xyz.kd5ujc.core.canonical.CanonicalJson.RenderError.TooLarge(xyz.kd5ujc.core.canonical.CanonicalJson.MaxRenderBytes)
          )
        )
      ),
      JsonSurface.render(dag)
    )
  }

  pureTest("single-key objects are always operations; data is quoted") {
    expect(p("""{"price": 5}""").isLeft, "an unknown single key is an error")
      .and(expect(p("""{"iff": [true, 1, 2]}""").isLeft, "a typo is rejected"))
      .and(expect(p("""{"": "a"}""").isLeft, "the empty key is no operation"))
      .and(expect.same(Right(Expr.Obj(TreeMap("price" -> int(5)))), p("""{"object": {"price": 5}}""")))
      .and(expect.same(Right(Expr.Apply(Op.Round, Vector(int(1)))), p("""{"round": [1]}""")))
      .and(expect.same(Right(Expr.Obj(TreeMap("price" -> int(5), "qty" -> int(1)))), p("""{"price": 5, "qty": 1}""")))
      .and(expect.same(Right(Expr.Lit(CanonicalValue.map(List("if" -> CInt(1))).fixture)), p("""{"literal": {"if": 1}}""")))
      .and(expect.same(Right(Expr.Obj(TreeMap("a" -> Expr.Lit(CNull), "b" -> int(1)))), p("""{"a": null, "b": 1}""")))
  }

  pureTest("strictly valid JSON only: duplicate keys and excessive depth are rejected") {
    expect(p("""{"a": 1, "a": 2}""").isLeft, "duplicate key")
      .and(expect(p(("[" * 300) + ("]" * 300)).isLeft, "depth 300"))
      .and(expect(p("1e-1000000000").isLeft, "unbounded literal scale"))
  }

  pureTest("the canonical program form round-trips, and identity is stable") {
    val src =
      """{"if": [{"==": [{"var": "$current.a"}, "0x01"]}, {"map": [{"var": "items"}, {"+": [{"var": "$current"}, 1]}]}, {"k": null, "v": [1, 2.5]}]}"""
    val prog = Parser.parse(src).fixture
    val bytes = Parser.encode(prog)
    expect
      .same(Right(prog), bytes.flatMap(Parser.decode))
      .and(expect.same(Parser.id[Sha256](prog), bytes.flatMap(Parser.decode).flatMap(Parser.id[Sha256](_))))
      .and(expect(Parser.decode(hex"a0").isLeft, "a bare map is not a program"))
  }

  private def v(path: String): Expr = Expr.Var(VarRef.parse(path).fixture, None)

  pureTest("{\"object\": ...} is a map expression with any keys, including operation names") {
    expect
      .same(Right(Expr.Obj(TreeMap("count" -> Expr.Apply(Op.Add, Vector(int(1), int(2)))))), p("""{"object": {"count": {"+": [1, 2]}}}"""))
      .and(expect.same(Right(Expr.Obj(TreeMap.empty)), p("""{"object": {}}""")))
      .and(expect.same(Right(Expr.Obj(TreeMap("a" -> int(1), "b" -> int(2)))), p("""{"object": {"a": 1, "b": 2}}""")))
      .and(expect(p("""{"object": [1]}""").isLeft, "object takes an object"))
  }

  pureTest("a single key starting with _ is data: host triggers read as map expressions") {
    expect
      .same(
        Right(Expr.Obj(TreeMap("_result" -> Expr.Obj(TreeMap("valid" -> Expr.Lit(CBool(false)), "error" -> text("no")))))),
        p("""{"_result": {"valid": false, "error": "no"}}""")
      )
      .and(expect.same(Right(Expr.Obj(TreeMap("_emit" -> Expr.Arr(Vector(v("x")))))), p("""{"_emit": [{"var": "x"}]}""")))
      .and(expect(Op.values.forall(o => !o.wire.startsWith(Parser.DataPrefix)), "no operation name starts with _"))
      .and(
        expect(
          (Op.values.map(_.wire).toSet ++ Ops.Aliases.keySet).intersect(Set(Parser.Literal, Parser.Variable, Parser.ObjectKey)).isEmpty,
          "the surface keywords are not operations"
        )
      )
      .and(expect(Ops.Aliases.keySet.intersect(Op.values.map(_.wire).toSet).isEmpty, "aliases do not shadow operations"))
  }

  pureTest("spreading is decided by the syntax: a variadic operation with a non-array argument") {
    val values = Expr.Apply(Op.Values, Vector(v("balances")))
    expect
      .same(Right(Expr.Spread(Op.Add, values)), p("""{"+": {"values": {"var": "balances"}}}"""))
      .and(expect.same(Right(Expr.Apply(Op.Add, Vector(values))), p("""{"+": [{"values": {"var": "balances"}}]}""")))
      .and(expect.same(Right(Expr.Spread(Op.Max, v("xs"))), p("""{"max": {"var": "xs"}}""")))
      .and(expect.same(Right(Expr.Apply(Op.Length, Vector(v("xs")))), p("""{"length": {"var": "xs"}}""")))
      .and(expect(Program.from(Expr.Spread(Op.Length, v("xs"))).isLeft, "only variadic operations spread"))
      .and(expect(Program.from(Expr.Spread(Op.Add, Expr.Arr(Vector(int(1))))).isLeft, "an array expression is an argument list"))
  }

  pureTest("var paths may be computed: text is a var path, an array the exact segments") {
    val cat = Expr.Apply(Op.Cat, Vector(text("content.balances."), v("from")))
    expect
      .same(Right(Expr.VarAt(cat, None)), p("""{"var": {"cat": ["content.balances.", {"var": "from"}]}}"""))
      .and(expect.same(Right(Expr.VarAt(Expr.Arr(Vector(text("m"), v("k"))), Some(CInt(0)))), p("""{"var": [["m", {"var": "k"}], 0]}""")))
      .and(expect.same(Right(Expr.VarAt(text("a"), None)), p("""{"var": [{"literal": "a"}]}""")))
      .and(expect.same(Right(Expr.Var(VarRef.Data(Vector("a")), Some(CInt(1)))), p("""{"var": ["a", 1]}""")))
      .and(expect(p("""{"var": true}""").isLeft, "a boolean is no path"))
  }

  pureTest("the SDK's names are aliases: accepted, and normalised in the canonical form") {
    val prog = Parser.parse("""{"getKey": [{"var": "m"}, "k"]}""").fixture
    expect
      .same(Expr.Apply(Op.Get, Vector(v("m"), text("k"))), prog.expr)
      .and(expect.same(Right(Expr.Apply(Op.Length, Vector(v("m")))), p("""{"size": {"var": "m"}}""")))
      .and(expect.same(Right(Expr.Apply(Op.Set, Vector(v("m"), text("k"), int(1)))), p("""{"setKey": [{"var": "m"}, "k", 1]}""")))
      .and(expect.same(Right(Expr.Apply(Op.Unset, Vector(v("m"), text("k")))), p("""{"deleteKey": [{"var": "m"}, "k"]}""")))
      .and(expect.same(Parser.parse("""{"get": [{"var": "m"}, "k"]}""").flatMap(Parser.encode), Parser.encode(prog)))
  }

  pureTest("computed paths and spreads round-trip through the canonical form") {
    val src = """{"+": {"map": [{"var": "xs"}, {"var": [["o", {"var": "$current"}], 0]}]}}"""
    val prog = Parser.parse(src).fixture
    expect.same(Right(prog), Parser.encode(prog).flatMap(Parser.decode))
  }

  // ---- the strict surface, written back

  private val keys = Gen.oneOf("a", "b", "count", "if", "var", "literal", "object", "_result", "x.y", "")
  private val texts = Gen.oneOf("", "a", "+", "0x0", "0xAB", "{}", "if", "é")

  private def lit: Gen[CanonicalValue] =
    Gen.oneOf[CanonicalValue](
      Gen.oneOf(CNull, CBool(true), CBool(false)),
      Gen.choose(-5, 5).map(i => CInt(i)),
      texts.map(t => CanonicalValue.text(t).fixture),
      Gen.const(CBytes(hex"00ff")),
      Gen.const(CanonicalValue.array(Vector(CInt(1), CBytes(hex"01"))).fixture),
      keys.map(k => CanonicalValue.map(List(k -> CInt(1))).fixture)
    )

  /** A default is never null (a null default is no default): mapped rather than filtered, so nothing is discarded. */
  private def default: Gen[CanonicalValue] = lit.map(d => if (d == CNull) CInt(1) else d)

  private def expr(depth: Int): Gen[Expr] = {
    val leaf = Gen.oneOf[Expr](
      lit.map(Expr.Lit(_)),
      Gen.oneOf("a", "a.b", "", "$current", "$x.0", "0").map(v),
      Gen.zip(Gen.oneOf("a", "$x"), default).map { case (q, d) => Expr.Var(VarRef.parse(q).fixture, Some(d)) }
    )
    if (depth <= 0) leaf
    else {
      val sub = expr(depth - 1)
      Gen.frequency(
        3 -> leaf,
        2 -> Gen.zip(Gen.oneOf(Op.Add, Op.If, Op.Not, Op.Map, Op.Values), Gen.listOfN(2, sub)).map {
          case (o, as) => Expr.Apply(o, as.toVector)
        },
        1 -> Gen
          .zip(
            Gen.oneOf(Ops.Variadic.toList),
            // an array expression would be an argument list (Program.from rejects it): spread its values instead
            sub.map {
              case a @ Expr.Arr(_) => Expr.Apply(Op.Values, Vector(a))
              case e               => e
            }
          )
          .map { case (o, a) => Expr.Spread(o, a) },
        1 -> Gen.zip(sub, Gen.option(default)).map { case (q, d) => Expr.VarAt(q, d) },
        1 -> Gen.listOfN(2, sub).map(is => Expr.Arr(is.toVector)),
        2 -> Gen.choose(0, 3).flatMap(n => Gen.listOfN(n, Gen.zip(keys, sub))).map(fs => Expr.Obj(TreeMap.from(fs)))
      )
    }
  }

  private given Show[Expr] = Show.fromToString
  private given Show[VarRef] = Show.fromToString

  /**
   * Syntax trees Program.from accepts by construction: shallow (depth 4, far inside both depth bounds), spellable var
   * paths, non-null defaults, and no spread of an array expression. Literals holding 0x-hex text have no surface form;
   * the generator's "0x0" and "0xAB" are not hex bytes.
   */
  private val exprs: Gen[Expr] = Gen.choose(0, 4).flatMap(expr)

  /** A generated tree as a program; a tree Program.from rejects is a failure of the generator, raised with its refusal. */
  private def accepted(e: Expr)(f: Program => Expectations): Expectations =
    f(Program.from(e).fixtureAt("a generated tree Program.from must accept"))

  test("the program generator stays within Program.from's bounds: depth, surface depth and canonical depth") {
    forall(exprs) { e =>
      expect(Program.from(e).isRight, s"accepted: ${Program.from(e)}")
        .and(
          expect(
            Parser.surfaceDepth(e, Kernels.Default) <= Program.MaxSurfaceDepth,
            s"surface depth ${Parser.surfaceDepth(e, Kernels.Default)}"
          )
        )
        .and(
          expect(
            Program.from(e).flatMap(Parser.canonical).forall(_.depth <= CanonicalValue.MaxDepth),
            "canonical depth within the value bound"
          )
        )
    }
  }

  test("render writes the surface: parsing it back gives the same program") {
    forall(exprs)(accepted(_) { prog =>
      expect.same(Right(prog), Parser.render(prog).flatMap(Parser.parse(_)))
    })
  }

  private given Show[(Expr, Expr)] = Show.fromToString

  test("Program.same is the trees' equality, a program read back from its surface included, and equal programs hash alike") {
    forall(Gen.zip(exprs, exprs)) {
      case (a, b) =>
        accepted(a) { p =>
          accepted(b) { q =>
            val copy = Parser.render(p).flatMap(Parser.parse(_)).fixtureAt("a rendered program reads back")
            // p's tree and its copy's, each last in an array after a literal: the walk reaches the literals last
            val tail = (e: Expr, n: Long) => Program.from(Expr.Arr(Vector(e, Expr.Lit(CInt(n))))).fixtureAt("a tree with a tail")
            expect
              .same(p.expr == q.expr, Program.same(p, q))
              .and(expect.same(p.expr == q.expr, p == q))
              .and(expect(!(copy.expr eq p.expr), "the copy is another tree"))
              .and(expect(Program.same(p, copy) && Program.same(copy, p), "a program is the same as its copy"))
              .and(expect.same(p.hashCode, copy.hashCode))
              .and(expect(Program.same(tail(p.expr, 1L), tail(copy.expr, 1L)), "the same tail"))
              .and(expect(!Program.same(tail(p.expr, 1L), tail(copy.expr, 2L)), "a tail one literal apart"))
          }
        }
    }
  }

  pureTest("Program.same takes an object's keys as text, whatever ordering either map keeps, both ways, as its hash does") {
    def obj(order: Ordering[String], fields: (String, Long)*): Program =
      Program.from(Expr.Obj(TreeMap.from(fields.map { case (k, n) => k -> (Expr.Lit(CInt(n)): Expr) })(using order))).fixtureAt("an object")
    // an ordering a caller may give, under which "a" and "A" are one key
    val caseless: Ordering[String] = Ordering.fromLessThan((a, b) => a.compareToIgnoreCase(b) < 0)
    val (lower, upper) = (obj(Ordering.String, "a" -> 1L), obj(caseless, "A" -> 1L))
    val (natural, reversed) = (obj(Ordering.String, "a" -> 1L, "b" -> 2L), obj(Ordering.String.reverse, "a" -> 1L, "b" -> 2L))
    expect(!Program.same(lower, upper) && !Program.same(upper, lower), "the keys a and A are two keys, both ways")
      .and(expect(lower != upper && upper != lower, "and two programs"))
      .and(expect(Program.same(natural, reversed) && Program.same(reversed, natural), "one object, kept in two orders"))
      .and(expect.same(natural.hashCode, reversed.hashCode))
      .and(expect(!Program.same(natural, obj(Ordering.String, "a" -> 1L, "c" -> 2L)), "a key apart"))
      .and(expect(!Program.same(natural, obj(Ordering.String.reverse, "a" -> 1L, "b" -> 3L)), "a field apart, in another order"))
  }

  pureTest("a var default is a literal; object and array defaults are quoted") {
    val m = CanonicalValue.map(List("var" -> CanonicalValue.text("y").fixture)).fixture
    expect
      .same(Right(Expr.Var(VarRef.Data(Vector("x")), Some(m))), p("""{"var": ["x", {"literal": {"var": "y"}}]}"""))
      .and(expect(p("""{"var": ["x", {"var": "y"}]}""").isLeft, "an unquoted object default could be read as code"))
      .and(expect(p("""{"var": ["x", []]}""").isLeft, "so could an array"))
  }

  pureTest("a tree whose literal has no surface form is no program, refused for the reason rendering gives (jlvm.md section 1)") {
    val hexText = CanonicalValue.text("0xab").fixture
    val third = CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(1, 3).fixture).fixture
    // 10,001 decimal places: one past the scale JSON reads
    val fine = CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(BigInt(1), BigInt(2).pow(10001)).fixture).fixture
    def unrendered(what: NotJson): Either[JlvmError, Unit] =
      Left(Malformed(MalformedReason.Render(RenderError.Canonical(NotJsonRepresentable(what)))))
    def from(v: CanonicalValue): Either[JlvmError, Unit] = Program.from(Expr.Lit(v)).map(_ => ())
    val both = CanonicalValue.array(Vector(hexText, third)).fixture
    val keyed = CanonicalValue.map(List("0xab" -> CInt(1))).fixture
    val upper = CanonicalValue.array(Vector(CanonicalValue.text("0xAB").fixture, CanonicalValue.text("0xabc").fixture)).fixture
    expect
      .same(Left(Malformed(MalformedReason.HexTextSurface)), from(hexText))
      .and(expect.same(unrendered(NotJson.NonTerminatingRational), from(third)))
      .and(expect.same(unrendered(NotJson.OverLongNumber), from(fine)))
      .and(expect.same(unrendered(NotJson.NonTerminatingRational), from(both)))
      .and(expect.same(Left(Malformed(MalformedReason.HexTextSurface)), from(CanonicalValue.map(List("k" -> hexText)).fixture)))
      // a default is checked too
      .and(
        expect.same(
          Left(Malformed(MalformedReason.HexTextSurface)),
          Program.from(Expr.Var(VarRef.Data(Vector("a")), Some(hexText))).map(_ => ())
        )
      )
      // a 0x key is text, and so is text with an uppercase digit or an odd count: each is a program, and renders
      .and(expect.same(Right("""{"literal":{"0xab":1}}"""), Program.from(Expr.Lit(keyed)).flatMap(Parser.render)))
      .and(expect.same(Right("""{"literal":["0xAB","0xabc"]}"""), Program.from(Expr.Lit(upper)).flatMap(Parser.render)))
  }

  pureTest("a value is checked for a surface form as its rendering refuses it, writing nothing (jlvm.md section 1)") {
    // the values of the Rust SDK's own test of its check: numbers at and past the digit and scale bounds, 0x-hex text,
    // and values with several faults, whose first number is the one the rendering writes first (a map's values in
    // code-point order of their keys, which is not their canonical order)
    def number(n: BigInt, d: BigInt): CanonicalValue = CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(n, d).fixture).fixture
    val third = number(1, 3)
    val pastScale = number(1, BigInt(2).pow(10001))
    val hexText = CanonicalValue.text("0xab").fixture
    def arr(vs:      CanonicalValue*): CanonicalValue = CanonicalValue.array(vs.toVector).fixture
    def map(entries: (String, CanonicalValue)*): CanonicalValue = CanonicalValue.map(entries.toList).fixture
    val values = List(
      third,
      pastScale,
      number(1, BigInt(2).pow(10000)),
      // 10,000 significant digits, then 10,001: 5 10^9998 + 1/2, then 10^9999 + 1/2
      number(BigInt(10).pow(9999) + 1, 2),
      number(BigInt(2) * BigInt(10).pow(9999) + 1, 2),
      hexText,
      CanonicalValue.text("0xAB").fixture,
      CanonicalValue.text("0xabc").fixture,
      CBytes(scodec.bits.ByteVector(0xab)),
      CInt(7),
      number(BigInt(2).pow(33218), 1),
      arr(hexText, third),
      arr(arr(pastScale), third),
      map("b"    -> pastScale, "aa" -> third),
      map("b"    -> third, "aa"     -> pastScale),
      map("0xab" -> CInt(1), "k"    -> hexText)
    )
    val mismatched = values.filter(v => JsonSurface.check(v) != JsonSurface.render(v).map(_ => ()))
    expect
      .same(Nil, mismatched)
      .and(expect.same(9, values.count(v => JsonSurface.render(v).isLeft)))
      .and(
        expect.same(
          Left(Malformed(MalformedReason.Render(RenderError.Canonical(NotJsonRepresentable(NotJson.NonTerminatingRational))))),
          JsonSurface.check(map("b" -> pastScale, "aa" -> third))
        )
      )
  }

  pureTest("a map expression is written and checked in code-point order of its keys, whatever ordering its map was built with") {
    def number(n:        BigInt, d: BigInt): CanonicalValue = CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(n, d).fixture).fixture
    def reversed(fields: (String, Expr)*): Expr = Expr.Obj(scala.collection.immutable.TreeMap(fields*)(using Ordering.String.reverse))
    val unwritable = reversed("b" -> Expr.Lit(number(1, BigInt(2).pow(10001))), "aa" -> Expr.Lit(number(1, 3)))
    expect
      .same(
        Left(Malformed(MalformedReason.Render(RenderError.Canonical(NotJsonRepresentable(NotJson.NonTerminatingRational))))),
        Program.from(unwritable).map(_ => ())
      )
      .and(
        expect.same(
          Right("""{"aa":1,"b":2}"""),
          Program.from(reversed("b" -> Expr.Lit(CInt(2)), "aa" -> Expr.Lit(CInt(1)))).flatMap(Parser.render)
        )
      )
      // and its shapes are checked in that order too: the spread at "aa" before the one at "b"
      .and(
        expect.same(
          Left(Malformed(MalformedReason.SpreadArgumentList(Op.Add))),
          Program
            .from(
              reversed(
                "b"  -> Expr.Spread(Op.Not, Expr.Var(VarRef.Data(Vector("a")), None)),
                "aa" -> Expr.Spread(Op.Add, Expr.Arr(Vector.empty))
              )
            )
            .map(_ => ())
        )
      )
  }

  pureTest("a computed var's path is rendered, and refused, before its default: in the program's order (jlvm.md section 1)") {
    val hexText = CanonicalValue.text("0xab").fixture
    val third = CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(1, 3).fixture).fixture
    val unrendered: Either[JlvmError, Unit] =
      Left(Malformed(MalformedReason.Render(RenderError.Canonical(NotJsonRepresentable(NotJson.NonTerminatingRational)))))
    def refusal(path: Expr, default: CanonicalValue) = Program.from(Expr.VarAt(path, Some(default))).flatMap(Parser.render).map(_ => ())
    expect
      .same(Left(Malformed(MalformedReason.HexTextSurface)), refusal(Expr.Lit(hexText), third))
      .and(expect.same(unrendered, JsonSurface.render(third).map(_ => ())))
      .and(expect.same(unrendered, refusal(Expr.Lit(third), hexText)))
      // a path that is an expression: its literals before the default's
      .and(expect.same(Left(Malformed(MalformedReason.HexTextSurface)), refusal(Expr.Arr(Vector(Expr.Lit(hexText))), third)))
      .and(expect.same(unrendered, refusal(Expr.Arr(Vector(Expr.Lit(third))), hexText)))
  }

  // ---- identity: distinct behaviour never shares an encoding

  pureTest("a var ref must be what its text reads back as: segments the text cannot spell are rejected") {
    def from(ref: VarRef) = Program.from(Expr.Var(ref, None))
    expect(from(VarRef.Data(Vector("a.b"))).isLeft, "a segment holding '.' would encode as the path a, b")
      .and(expect(from(VarRef.Data(Vector("a", "b"))).isRight, "the path a, b"))
      .and(expect(from(VarRef.Data(Vector(""))).isLeft, "an empty segment would encode as the whole data"))
      .and(expect(from(VarRef.Data(Vector("a", ""))).isLeft, "an empty segment does not read back"))
      .and(expect(from(VarRef.Data(Vector("$x"))).isLeft, "a data path spelling a binding"))
      .and(expect(from(VarRef.Bound("x.y", Vector.empty)).isLeft, "a binding name holding '.'"))
      .and(expect(from(VarRef.Bound("", Vector("a"))).isLeft, "an empty binding name"))
      .and(expect(from(VarRef.Bound("x", Vector("a.b"))).isLeft, "a bound path segment holding '.'"))
      .and(expect(from(VarRef.Data(Vector.empty)).isRight, "the whole data"))
  }

  pureTest("a null default is no default: the syntax tree never holds one, since the canonical form drops it") {
    expect(Program.from(Expr.Var(VarRef.Data(Vector("a")), Some(CNull))).isLeft, "var")
      .and(expect(Program.from(Expr.Var(VarRef.Bound("x", Vector.empty), Some(CNull))).isLeft, "a bound var"))
      .and(expect(Program.from(Expr.VarAt(text("a"), Some(CNull))).isLeft, "a computed var"))
      .and(expect.same(Right(Expr.Var(VarRef.Data(Vector("a")), None)), p("""{"var": ["a", null]}""")))
      .and(expect.same(Right(Expr.VarAt(Expr.Arr(Vector(text("a"))), None)), p("""{"var": [["a"], null]}""")))
  }

  private val wildRefs: Gen[VarRef] = Gen.oneOf(
    Gen.choose(0, 2).flatMap(n => Gen.listOfN(n, Gen.oneOf("a", "b", "a.b", "", "$x", "0"))).map(s => VarRef.Data(s.toVector)),
    Gen
      .zip(Gen.oneOf("x", "", "x.y", "$x"), Gen.choose(0, 2).flatMap(n => Gen.listOfN(n, Gen.oneOf("a", "a.b", ""))))
      .map { case (n, s) => VarRef.Bound(n, s.toVector) }
  )

  test("every accepted program decodes from its encoding to itself, so no two share an encoding or an identity") {
    forall(Gen.zip(wildRefs, Gen.option(lit), Gen.option(lit))) {
      case (ref, d1, d2) =>
        val e = Expr.Arr(Vector(Expr.Var(ref, d1), Expr.VarAt(text("a"), d2)))
        // the refusal each input has, in the order the checks meet them: none, for one the program must accept
        val refusal = List(
          Option.when(d1.contains(CNull))(Malformed(MalformedReason.NullDefault)),
          Option.when(!VarRef.parse(ref.render).contains(ref))(Malformed(MalformedReason.UnspellablePath(Preview.of(ref.render)))),
          Option.when(d2.contains(CNull))(Malformed(MalformedReason.NullDefault))
        ).flatten.headOption
        val built = Program.from(e)
        refusal.fold(
          expect
            .same(Right(e), built.map(_.expr))
            .and(expect.same(built, built.flatMap(prog => Parser.encode(prog).flatMap(Parser.decode))))
        )(r => expect.same(Left(r), built))
    }
  }

  pureTest("a program is built only by Program.from: no product mirror can bypass its checks") {
    expect(!scala.compiletime.testing.typeChecks("summon[scala.deriving.Mirror.ProductOf[Program]]"), "Program")
      .and(expect(!scala.compiletime.testing.typeChecks("summon[scala.deriving.Mirror.ProductOf[Compiled]]"), "Compiled"))
  }

  // ---- rendering: exact, within the depth bound

  pureTest("150 nested computed var paths render within the depth bound and read back as the same program") {
    val src = ("""{"var":""" * 150) + "\"a\"" + ("}" * 150)
    val prog = Parser.parse(src)
    expect(prog.isRight, "parses")
      .and(expect.same(prog, prog.flatMap(Parser.render).flatMap(Parser.parse(_))))
      .and(expect.same(Right(src), prog.flatMap(Parser.render)))
  }

  /** Arrays and objects nested, empty ones included, as the canonical JSON parser counts them. */
  private def textNesting(text: String): Int = nesting(io.circe.parser.parse(text).fixture)

  private def nesting(j: Json): Int =
    j.arrayOrObject(
      0,
      a => 1 + a.foldLeft(0)((d, x) => math.max(d, nesting(x))),
      o => 1 + o.values.foldLeft(0)((d, x) => math.max(d, nesting(x)))
    )

  private val structured: Gen[CanonicalValue] =
    Gen.oneOf[CanonicalValue](
      CanonicalValue.array(Vector(CInt(1))).fixture,
      CanonicalValue.map(List("k" -> CanonicalValue.array(Vector(CInt(1))).fixture)).fixture,
      CanonicalValue.array(Vector.empty).fixture
    )

  private val chainLeaf: Gen[Expr] =
    Gen.oneOf[Expr](
      Gen.const(v("a")),
      Gen.zip(Gen.oneOf("a", "$x"), Gen.oneOf(structured, Gen.const(CInt(1)))).map {
        case (q, d) => Expr.Var(VarRef.parse(q).fixture, Some(d))
      },
      structured.map(Expr.Lit(_)),
      Gen.const(int(1)),
      // empty containers of the program's own structure: each a level of the rendered text
      Gen.const(Expr.Arr(Vector.empty)),
      Gen.const(Expr.Obj(TreeMap.empty)),
      Gen.const(Expr.Apply(Op.Add, Vector.empty))
    )

  /** Deep chains of every wrapper, so the bound is reached through each kind of nesting. */
  private def chain(n: Int): Gen[Expr] =
    (1 to n).foldLeft(chainLeaf) { (inner, _) =>
      inner.flatMap { e =>
        Gen.oneOf[Expr](
          Gen.const(Expr.VarAt(e, None)),
          Gen.oneOf(structured, Gen.const(CInt(0))).map(d => Expr.VarAt(e, Some(d))),
          Gen.const(Expr.Apply(Op.Not, Vector(e))),
          Gen.const(Expr.Apply(Op.Let, Vector(Expr.Arr(Vector.empty), e))),
          Gen.const(Expr.Arr(Vector(e))),
          Gen.const(Expr.Obj(TreeMap("k" -> e))),
          Gen.const(Expr.Obj(TreeMap("_k" -> e))),
          Gen.const(e match {
            case Expr.Arr(_) => Expr.Spread(Op.Add, Expr.Obj(TreeMap("k" -> e)))
            case other       => Expr.Spread(Op.Add, other)
          })
        )
      }
    }

  test("every program Program.from accepts, the deepest included, renders within the bound and reads back exactly") {
    forall(Gen.choose(60, 260).flatMap(chain)) { e =>
      Program.from(e) match {
        case Left(err) => expect(err.isInstanceOf[JlvmError.Limit], s"only the depth bound rejects a chain: $err")
        case Right(prog) =>
          val rendered = Parser.render(prog)
          expect
            .same(Right(prog), rendered.flatMap(Parser.parse(_)))
            .and(expect(rendered.forall(textNesting(_) <= CanonicalValue.MaxDepth), "within the JSON depth bound"))
      }
    }
  }

  test("the surface depth Program.from bounds is the depth of the rendered text") {
    // chains of 40 wrappers nest at most 3 levels each (surface or canonical), plus a few for the leaf: within the bound
    forall(Gen.oneOf(exprs, Gen.choose(1, 40).flatMap(chain)))(accepted(_) { prog =>
      expect.same(Parser.render(prog).map(textNesting), Right(Parser.surfaceDepth(prog.expr, Kernels.Default)))
    })
  }

  // ---- results: 0x-hex text has no surface form

  private def t(s: String): CanonicalValue = CanonicalValue.text(s).fixture

  pureTest("rendering a value checks it reads back: 0x-hex text, at any depth, is an error rather than bytes") {
    val hexText = t("0xab")
    expect(JsonSurface.render(hexText).isLeft, "text 0xab")
      .and(expect(JsonSurface.render(CanonicalValue.array(Vector(CInt(1), hexText)).fixture).isLeft, "in an array"))
      .and(expect(JsonSurface.render(CanonicalValue.map(List("k" -> hexText)).fixture).isLeft, "in a map"))
      .and(expect.same(Right("\"0xab\""), JsonSurface.render(CBytes(hex"ab"))))
      .and(expect.same(Right("""{"0xab":"0xab"}"""), JsonSurface.render(CanonicalValue.map(List("0xab" -> CBytes(hex"ab"))).fixture)))
      .and(expect.same(Right("\"0xAB\""), JsonSurface.render(t("0xAB"))))
  }

  // ------------------------------------------------------------------ the canonical form, against the generated codec

  /** `v` with its `n`th map, in pre-order, made `f` of it; how many maps were left to count (negative once it is made). */
  private def atMap(v: CanonicalValue, n: Int, f: CMap => CanonicalValue): (CanonicalValue, Int) =
    v match {
      case m: CMap if n == 0 => (f(m), -1)
      case m: CMap =>
        m.entries.toList.foldLeft((m: CanonicalValue, n - 1)) {
          case ((acc: CMap, k), (key, x)) if k >= 0 =>
            val (y, left) = atMap(x, k, f)
            (if (left < 0) CanonicalValue.updated(acc, CanonicalValue.text(key).fixture, y).fixture else acc, left)
          case (done, _) => done
        }
      case CArray(xs) =>
        xs.zipWithIndex.foldLeft((v, n)) {
          case ((acc: CArray, k), (x, i)) if k >= 0 =>
            val (y, left) = atMap(x, k, f)
            (if (left < 0) CanonicalValue.array(acc.values.updated(i, y)).fixture else acc, left)
          case (done, _) => done
        }
      case other => (other, n)
    }

  private val replacements: List[CanonicalValue] = List(
    CInt(1),
    CanonicalValue.text("x").fixture,
    CanonicalValue.text("+").fixture,
    CanonicalValue.text("getKey").fixture,
    CanonicalValue.text("a..b").fixture,
    CanonicalValue.text("$").fixture,
    CBool(true),
    CanonicalValue.bytes(hex"00"),
    EmptyArray,
    CanonicalValue.array(Vector(EmptyMap, CInt(1))).fixture,
    EmptyMap,
    CanonicalValue.map(List("lit" -> CInt(1))).fixture,
    CanonicalValue.map(List("var" -> CInt(1))).fixture,
    CanonicalValue.map(List("arr" -> EmptyMap)).fixture
  )

  /** A map changed: a key added, its first key removed, or its first key's value replaced. */
  private val mutations: Vector[CMap => CanonicalValue] =
    Vector[CMap => CanonicalValue](
      m => CanonicalValue.updated(m, CanonicalValue.text("x").fixture, CInt(1)).fixture,
      m => m.entries.keys.headOption.fold(m: CanonicalValue)(k => CanonicalValue.removed(m, CanonicalValue.text(k).fixture))
    ) ++ replacements.map { r => (m: CMap) =>
      m.entries.keys.headOption.fold(m: CanonicalValue)(k => CanonicalValue.updated(m, CanonicalValue.text(k).fixture, r).fixture)
    }

  test("the canonical form is the generated codec's both ways, and so is every refusal of a changed one, path and all") {
    forall(Gen.zip(exprs, Gen.choose(0, 24), Gen.choose(0, mutations.size - 1))) {
      case (e, n, which) =>
        val mutation = mutations(which)
        val wire = Parser.toWire(e)
        val generated = xyz.kd5ujc.models.jlvm.JlvmProgram.codec.encode(xyz.kd5ujc.models.jlvm.JlvmProgram(1, wire))
        val changed = generated.map(atMap(_, n, mutation)._1)
        def decoded(f: CanonicalValue) = xyz.kd5ujc.models.jlvm.JlvmProgram.codec.decoder.decode(f).map(_.expr)
        val written = CanonicalForm.write(wire, Parser.MaxCanonicalWeight)
        val read = changed.map(CanonicalForm.read)
        expect(written == generated, s"written\n$written\ngenerated\n$generated")
          .and(expect(read == changed.map(decoded), s"read\n$read\ndecoded\n${changed.map(decoded)}"))
          .and(expect(generated.map(f => CanonicalForm.read(f)) == generated.map(_ => Right(wire)), "the form reads back as its tree"))
    }
  }
}
