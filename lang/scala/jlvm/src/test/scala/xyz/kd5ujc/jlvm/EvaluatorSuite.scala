package xyz.kd5ujc.jlvm

import cats.Show
import cats.effect.{IO, Resource}

import scala.collection.immutable.TreeMap

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalGens, CanonicalValue, Preview}
import xyz.kd5ujc.test.{fixture, fixtureAt}

import org.scalacheck.Gen
import org.scalacheck.rng.Seed
import weaver.scalacheck.Checkers
import weaver.{Expectations, IOSuite}

object EvaluatorSuite extends IOSuite with Checkers {

  type Res = Jlvm
  def sharedResource: Resource[IO, Jlvm] = Resource.eval(Jlvm.load[IO])

  private def check(name: String)(f: Jlvm ?=> Expectations) = test(name)(jlvm => IO(f(using jlvm)))

  private given Show[Expr] = Show.fromToString

  private def program(json: String): Program = Parser.parse(json).fixture
  private def value(json:   String): CanonicalValue = JsonSurface.parse(json).fixture

  /**
   * Schedule v3's operation costs without its input and result charges: this suite pins what the operations charge,
   * which the inputs' and the result's charges (IoChargesSuite, and the vectors) would only add to.
   */
  private val OpsOnly = GasSchedule.V3.copy(io = None)

  private def eval(
    json:   String,
    data:   String = "{}",
    env:    Map[String, CanonicalValue] = Map.empty,
    driver: Config.Driver = Config.Driver.StackMachine,
    limit:  Long = GasLimit.Default.amount.value
  )(using jlvm: Jlvm): Outcome =
    jlvm.evaluate(program(json), value(data), env, Config(limit = GasLimit(Gas(limit)), schedule = OpsOnly, driver = driver))

  private def result(json: String, data: String = "{}", env: Map[String, CanonicalValue] = Map.empty)(using Jlvm) =
    eval(json, data, env).result

  private def ok(json: String): Either[JlvmError, CanonicalValue] = Right(value(json))

  check("computed path errors preserve the original typed path refusal") {
    val refusal = JlvmError.PathRefusal.EmptyPathSegment(Preview.of("a..b"))
    expect.same(Left(JlvmError.Domain(Site.Var, JlvmError.DomainReason.ComputedPath(refusal))), result("""{"var":{"literal":"a..b"}}"""))
  }

  // ---- values

  check("operations, literals, arrays and objects evaluate element-wise") {
    expect
      .same(ok("3"), result("""{"+": [1, 2]}"""))
      .and(expect.same(ok("[2, 3]"), result("""[{"+": [1, 1]}, 3]""")))
      .and(expect.same(ok("""{"a": 2, "b": "x"}"""), result("""{"a": {"*": [1, 2]}, "b": "x"}""")))
      .and(expect.same(ok("""{"a": 1}"""), result("""{"a": 1, "b": null}""")))
      .and(expect.same(ok("""{"active": true, "age": 30, "name": "John"}"""), result("""{"name": "John", "age": 30, "active": true}""")))
      .and(expect.same(ok("{}"), result("{}")))
  }

  check("var reads data paths and array indices; absent paths are null or the default") {
    val data = """{"a": {"b": [10, 20]}, "z": 0}"""
    expect
      .same(ok("20"), result("""{"var": "a.b.1"}""", data))
      .and(expect.same(ok("null"), result("""{"var": "a.b.2"}""", data)))
      .and(expect.same(ok("null"), result("""{"var": "a.b.01"}""", data)))
      .and(expect.same(ok("5"), result("""{"var": ["missing", 5]}""", data)))
      .and(expect.same(ok("0"), result("""{"var": ["z", 5]}""", data)))
      .and(expect.same(Right(value(data)), result("""{"var": ""}""", data)))
  }

  check("$ reads host bindings, which let and callbacks shadow; an unbound name is an error unless defaulted") {
    val env = Map("ordinal" -> CInt(42))
    expect
      .same(ok("43"), result("""{"+": [{"var": "$ordinal"}, 1]}""", env = env))
      .and(expect.same(ok("1"), result("""{"let": [[["ordinal", 1]], {"var": "$ordinal"}]}""", env = env)))
      .and(expect(result("""{"var": "$epochProgress"}""").isLeft, "unbound"))
      .and(expect.same(ok("0"), result("""{"var": ["$epochProgress", 0]}""")))
  }

  check("let binds sequentially, in either surface form") {
    expect
      .same(ok("3"), result("""{"let": [[["x", 1], ["y", {"+": [{"var": "$x"}, 1]}]], {"+": [{"var": "$x"}, {"var": "$y"}]}]}"""))
      .and(expect.same(ok("3"), result("""{"let": [{"a": 1, "b": {"+": [{"var": "$a"}, 1]}}, {"+": [{"var": "$a"}, {"var": "$b"}]}]}""")))
      .and(expect(Parser.parse("""{"let": [[["x.y", 1]], 0]}""").flatMap(Compiled(_)).isLeft, "dotted names"))
      .and(expect(Parser.parse("""{"let": [[["x", 1], ["x", 2]], 0]}""").flatMap(Compiled(_)).isLeft, "duplicates"))
  }

  // ---- map expressions

  /** The order a generated map expression's fields are written in. */
  private enum Written(val order: Ordering[String]) {
    case Utf16 extends Written(Ordering.String)
    case Reversed extends Written(Ordering.String.reverse)
    case CodePoints extends Written(Kernels.CodePoints)
  }

  /** A generated map expression's field: a literal, or a map expression of literals. */
  private enum Field {
    case Literal(value: CanonicalValue)
    case Nested(fields: Vector[(String, CanonicalValue)], written: Written)

    def expr: Expr = this match {
      case Literal(v)    => Expr.Lit(v)
      case Nested(fs, w) => Expr.Obj(TreeMap.from(fs.map { case (k, v) => k -> Expr.Lit(v) })(using w.order))
    }

    /** Its value, and its operation gas: a literal's, or `literal + element × n` and each field's. */
    def expected: (CanonicalValue, Gas) = this match {
      case Literal(v)    => (v, OpsOnly.literal)
      case Nested(fs, _) => (CanonicalValue.map(fs).fixture, OpsOnly.literal + (OpsOnly.element + OpsOnly.literal) * fs.size.toLong)
    }
  }

  test("a map expression is the map of its fields, whatever their keys and the order they are written in") { jlvm =>
    val scalar: Gen[CanonicalValue] = Gen.oneOf(
      Gen.const(CNull),
      Gen.oneOf(True, False),
      Gen.choose(-1000L, 1000L).map(CInt(_)),
      Gen.alphaStr.map(s => CanonicalValue.text(s).fixture)
    )
    // keys from core's generator (U+FFFF and U+10000 among them: code-point and UTF-16 order apart), some sharing a prefix
    def fields[A](of: Gen[A]): Gen[Vector[(String, A)]] = for {
      prefix <- Gen.oneOf("", "k" * 300)
      n      <- Gen.choose(0, 8)
      kvs    <- Gen.listOfN(n, Gen.zip(CanonicalGens.text.map(prefix + _), of))
    } yield kvs.toMap.toVector
    given Show[Field] = Show.fromToString
    given Show[Written] = Show.fromToString
    val written = Gen.oneOf(Written.values.toSeq)
    val field: Gen[Field] = Gen.frequency(4 -> scalar.map(Field.Literal(_)), 1 -> Gen.zip(fields(scalar), written).map(Field.Nested(_, _)))
    forall(Gen.zip(fields(field), written)) {
      case (kvs, w) =>
        val e = Expr.Obj(TreeMap.from(kvs.map { case (k, f) => k -> f.expr })(using w.order))
        val v = CanonicalValue.map(kvs.map { case (k, f) => k -> f.expected._1 }).fixture
        val gas = kvs.foldLeft(OpsOnly.literal + OpsOnly.element * kvs.size.toLong) { case (g, (_, f)) => g + f.expected._2 }
        val outcomes = Config.Driver.values.toVector.map { d =>
          jlvm.evaluate(Program.from(e).fixture, EmptyMap, Map.empty, Config(schedule = OpsOnly, driver = d))
        }
        outcomes.foldLeft(success) { (acc, o) =>
          acc
            .and(expect.same(Right(v), o.result))
            .and(expect.same(Right((v.weight, v.nodes, v.depth)), o.result.map(r => (r.weight, r.nodes, r.depth))))
            .and(expect.same(gas, o.gasUsed))
        }
    }
  }

  check("a map expression drops null fields, nests, and evaluates its fields in code-point order of their keys") {
    // U+FFFF is before U+10000 by code point, after it by UTF-16 unit: the map lists them the other way round
    val surrogates = result("""{"\uFFFF": 1, "\uD800\uDC00": 2, "a": null}""")
    expect
      .same(Right(CanonicalValue.map(Vector("\uFFFF" -> CInt(1), "\uD800\uDC00" -> CInt(2))).fixture), surrogates)
      .and(expect.same(Right(Vector("\uD800\uDC00", "\uFFFF")), surrogates.map { case CMap(m) => m.keys; case _ => Vector.empty }))
      .and(expect.same(ok("""{"c": 1}"""), result("""{"a": null, "b": {"var": "missing"}, "c": 1}""")))
      .and(expect.same(ok("{}"), result("""{"a": null, "b": {"var": "missing"}}""")))
      .and(
        expect.same(
          ok("""{"a": {"c": {"d": 1}}, "e": [1, {"f": 2}]}"""),
          result("""{"a": {"b": null, "c": {"object": {"d": 1}}}, "e": [1, {"f": 2, "g": null}]}""")
        )
      )
      // the first failing field by code point fails the expression, U+FFFF's before U+10000's
      .and(
        expect.same(
          Left(JlvmError.Arithmetic(Op.Div, JlvmError.ArithmeticReason.DivisionByZero)),
          result("""{"\uD800\uDC00": {"var": {"literal": "a..b"}}, "\uFFFF": {"/": [1, 0]}}""")
        )
      )
  }

  check("a map expression written in UTF-16 order still evaluates its fields by code point, paying up to the first failure") {
    // in UTF-16 order U+10000 (a surrogate pair) comes first; by code point U+FFFF does
    def run(e: Expr) = summon[Jlvm].evaluate(Program.from(e).fixture, EmptyMap, Map.empty, Config(schedule = OpsOnly))
    val divide = Expr.Apply(Op.Div, Vector(Expr.Lit(CInt(1)), Expr.Lit(CInt(0))))
    val path = Expr.VarAt(Expr.Lit(CanonicalValue.text("a..b").fixture), None)
    val alone = run(divide)
    val both = run(Expr.Obj(TreeMap("\uD800\uDC00" -> path, "\uFFFF" -> divide)(using Ordering.String)))
    expect
      .same(Left(JlvmError.Arithmetic(Op.Div, JlvmError.ArithmeticReason.DivisionByZero)), both.result)
      .and(expect.same(alone.result, both.result))
      .and(expect.same(OpsOnly.literal + OpsOnly.element * 2L + alone.gasUsed, both.gasUsed))
  }

  check("a host-built map expression holding a key twice is refused when it compiles, as Rust and TypeScript refuse it") {
    // an ordering that tells apart two strings of the same text, the first before the second, so a map holds both
    val (first, second) = (String.valueOf(Array('a')), String.valueOf(Array('a')))
    val byIdentity: Ordering[String] = (a, b) =>
      (a.compareTo(b), a eq b, a eq first) match {
        case (0, true, _)   => 0
        case (0, false, f)  => if (f) -1 else 1
        case (byText, _, _) => byText
      }
    def twice(x: CanonicalValue, y: CanonicalValue) =
      Program.from(Expr.Obj(TreeMap(first -> Expr.Lit(x), second -> Expr.Lit(y))(using byIdentity))).fixture
    val refusal = Left(JlvmError.Malformed(JlvmError.MalformedReason.ObjectKey(CanonicalError.DuplicateKey(Preview.of("a")))))
    Vector(twice(CNull, CInt(1)), twice(CInt(1), CInt(2))).foldLeft(success) { (acc, p) =>
      acc
        .and(expect.same(refusal, Compiled(p).map(_ => ())))
        .and(expect.same(Outcome(Gas.Zero, refusal), summon[Jlvm].evaluate(p, EmptyMap, Map.empty, Config(schedule = OpsOnly))))
    }
  }

  check("a map expression past the depth or weight bound is refused at the map expression, depth first") {
    val deep = (1 until MaxDepth).foldLeft[CanonicalValue](CNull)((v, _) => CanonicalValue.array(Vector(v)).fixture)
    val heavy = CanonicalValue.text("t" * 8500000).fixture
    val data = CanonicalValue.map(Vector("deep" -> deep, "t" -> heavy)).fixture
    def run(json:     String) = summon[Jlvm].evaluate(program(json), data, Map.empty, Config(schedule = OpsOnly)).result
    def limit(reason: JlvmError.LimitReason) = Left(JlvmError.Limit(reason))
    val depth = limit(JlvmError.LimitReason.Canonical(JlvmError.Construct.ObjectLiteral, CanonicalError.DepthExceeded(MaxDepth.toLong)))
    val weight = limit(JlvmError.LimitReason.ValueWeight(JlvmError.Construct.ObjectLiteral, Values.MaxWeight))
    expect
      .same(MaxDepth - 1, deep.depth)
      .and(expect.same(Right(MaxDepth), run("""{"a": {"var": "deep"}, "b": null}""").map(_.depth)))
      .and(expect.same(depth, run("""{"a": {"object": {"b": {"var": "deep"}}}, "c": null}""")))
      .and(expect.same(weight, run("""{"a": {"var": "t"}, "b": {"var": "t"}}""")))
      .and(expect.same(depth, run("""{"a": {"var": "t"}, "b": {"var": "t"}, "c": {"object": {"d": {"var": "deep"}}}}""")))
  }

  // ---- laziness

  check("if, and, or and default evaluate only what decides the result") {
    val boom = """{"/": [1, 0]}"""
    expect
      .same(ok("1"), result(s"""{"if": [true, 1, $boom]}"""))
      .and(expect.same(ok("2"), result(s"""{"if": [false, $boom, true, 2, $boom]}""")))
      .and(expect.same(ok("0"), result(s"""{"and": [0, $boom]}""")))
      .and(expect.same(ok("\"x\""), result(s"""{"or": ["x", $boom]}""")))
      .and(expect.same(ok("5"), result(s"""{"default": [null, 0, 5, $boom]}""")))
      .and(expect.same(ok("null"), result("""{"default": [null, 0]}""")))
      .and(expect.same(ok("true"), result("""{"and": []}""")))
      .and(expect.same(ok("false"), result("""{"or": []}""")))
      .and(expect.same(ok("1"), result("""{"if": [true, 1]}""")))
      .and(expect.same(ok("null"), result("""{"if": [false, 1, false, 2]}""")))
      .and(expect(Parser.parse("""{"if": [true]}""").flatMap(Compiled(_)).isLeft, "if needs a condition and a branch"))
  }

  check("reduce without an initial value starts from the first element; an empty array gives null") {
    val sum = """{"+": [{"var": "$accumulator"}, {"var": "$current"}]}"""
    val indices = """{"cat": [{"var": "$accumulator"}, {"var": "$index"}]}"""
    expect
      .same(ok("10"), result(s"""{"reduce": [[1, 2, 3, 4], $sum]}"""))
      .and(expect.same(ok("42"), result(s"""{"reduce": [[42], $sum]}""")))
      .and(expect.same(ok("null"), result(s"""{"reduce": [[], $sum]}""")))
      .and(expect.same(ok("null"), result(s"""{"reduce": [{"var": "absent"}, $sum]}""")))
      .and(expect.same(ok("\"a12\""), result(s"""{"reduce": [["a", "b", "c"], $indices]}""")))
  }

  check("a plain path naming a let binding is rejected; the binding, the data and the element are each explicit") {
    def compiles(json: String) = Parser.parse(json).flatMap(Compiled(_)).isRight
    expect(!compiles("""{"let": [[["x", 5]], {"var": "x"}]}"""), "the body")
      .and(expect(!compiles("""{"let": [[["x", 5], ["y", {"var": "x.a"}]], 0]}"""), "a later binding"))
      .and(expect(!compiles("""{"let": [[["x", 5]], {"map": [[1], {"var": "x"}]}]}"""), "inside a callback"))
      .and(expect(compiles("""{"let": [[["y", {"var": "x"}], ["x", 5]], 0]}"""), "an earlier binding sees the data"))
      .and(expect.same(ok("5"), result("""{"let": [[["x", 5]], {"var": "$x"}]}""")))
      .and(expect.same(ok("7"), result("""{"let": [[["x", 5]], {"var": [["x"]]}]}""", """{"x": 7}""")))
  }

  // ---- callbacks

  check("callbacks bind $current, $index and $accumulator; plain paths fall through to the data") {
    val data = """{"xs": [1, 2, 3, 4], "k": 2, "people": [{"age": 30}, {"age": 12}]}"""
    expect
      .same(ok("[2, 4, 6, 8]"), result("""{"map": [{"var": "xs"}, {"*": [{"var": "$current"}, 2]}]}""", data))
      .and(expect.same(ok("[3, 4]"), result("""{"filter": [{"var": "xs"}, {">": [{"var": "$current"}, {"var": "k"}]}]}""", data)))
      .and(expect.same(ok("10"), result("""{"reduce": [{"var": "xs"}, {"+": [{"var": "$accumulator"}, {"var": "$current"}]}, 0]}""", data)))
      .and(expect.same(ok("[0, 1, 2, 3]"), result("""{"map": [{"var": "xs"}, {"var": "$index"}]}""", data)))
      .and(
        expect.same(
          ok("[30]"),
          result("""{"map": [{"filter": [{"var": "people"}, {">=": [{"var": "$current.age"}, 18]}]}, {"var": "$current.age"}]}""", data)
        )
      )
      .and(
        expect.same(
          ok("[[1, 4], [1, 4]]"),
          result("""{"map": [[1, 2], {"map": [[1, 2], {"*": [{"var": "$current"}, {"var": "$current"}]}]}]}""")
        )
      )
  }

  check("all, some (with a quorum), none, find and count") {
    val data = """{"xs": [1, 2, 3]}"""
    expect
      .same(ok("true"), result("""{"all": [{"var": "xs"}, {">": [{"var": "$current"}, 0]}]}""", data))
      .and(expect.same(ok("false"), result("""{"all": [[], true]}""")))
      .and(expect.same(ok("true"), result("""{"some": [{"var": "xs"}, {">": [{"var": "$current"}, 2]}]}""", data)))
      .and(expect.same(ok("false"), result("""{"some": [{"var": "xs"}, {">": [{"var": "$current"}, 1]}, 3]}""", data)))
      .and(expect.same(ok("true"), result("""{"some": [{"var": "xs"}, {">": [{"var": "$current"}, 1]}, 2]}""", data)))
      .and(expect.same(ok("true"), result("""{"none": [{"var": "xs"}, {">": [{"var": "$current"}, 5]}]}""", data)))
      .and(expect.same(ok("2"), result("""{"find": [{"var": "xs"}, {">": [{"var": "$current"}, 1]}]}""", data)))
      .and(expect.same(ok("null"), result("""{"find": [{"var": "xs"}, false]}""", data)))
      .and(expect.same(ok("2"), result("""{"count": [{"var": "xs"}, {">": [{"var": "$current"}, 1]}]}""", data)))
      .and(expect.same(ok("3"), result("""{"count": [{"var": "xs"}]}""", data)))
      .and(expect.same(ok("[]"), result("""{"map": [{"var": "absent"}, 1]}""", data)))
      .and(expect(result("""{"map": [5, 1]}""").isLeft, "only arrays (or null) iterate"))
  }

  check("all, some and find stop at the first decisive element") {
    val boom = """{"/": [1, {"-": [{"var": "$current"}, 2]}]}"""
    expect
      .same(ok("false"), result(s"""{"all": [[1, 0, 2], {"and": [{"var": "$$current"}, $boom]}]}"""))
      .and(expect.same(ok("true"), result(s"""{"some": [[3, 2], {"!!": $boom}]}""")))
      .and(expect.same(ok("3"), result(s"""{"find": [[3, 2], {"!!": $boom}]}""")))
  }

  check("count with a callback is a callback, decided by the syntax, not by evaluated arguments") {
    expect.same(ok("1"), result("""{"count": [[0, 7], {"var": "$current"}]}"""))
  }

  check("missing and missing_some read the data") {
    val data = """{"a": 1, "b": {"c": 2}}"""
    expect
      .same(ok("""["x"]"""), result("""{"missing": ["a", "b.c", "x"]}""", data))
      .and(expect.same(ok("""["x"]"""), result("""{"missing": [["a", "x"]]}""", data)))
      .and(expect.same(ok("[]"), result("""{"missing_some": [1, ["a", "x"]]}""", data)))
      .and(expect.same(ok("""["x", "y"]"""), result("""{"missing_some": [2, ["a", "x", "y"]]}""", data)))
  }

  // ---- callback scope (decision C1): the element first, then the data

  check("inside a callback a plain path reads the element first, then the data; \"\" is the element") {
    val data = """{"x": 1, "k": 2, "proofs": [{"address": "a"}, {"address": "b"}], "items": [{"x": 2}, {"y": 3}]}"""
    expect
      .same(ok("""["a", "b"]"""), result("""{"map": [{"var": "proofs"}, {"var": "address"}]}""", data))
      .and(expect.same(ok("[2, 1]"), result("""{"map": [{"var": "items"}, {"var": "x"}]}""", data)))
      .and(expect.same(ok("[1, 2]"), result("""{"map": [[1, 2], {"var": ""}]}""", data)))
      .and(expect.same(ok("[3]"), result("""{"filter": [[2, 3], {"!==": [{"var": ""}, {"var": "k"}]}]}""", data)))
      .and(expect.same(ok("1"), result("""{"var": "x"}""", data)))
  }

  check("nested callbacks: the innermost element, then the enclosing ones, then the data") {
    val data = """{"z": 0, "rows": [{"a": 1, "cells": [{"b": 10}, {"a": 5, "b": 20}]}]}"""
    expect.same(
      ok("[[11, 25]]"),
      result("""{"map": [{"var": "rows"}, {"map": [{"var": "cells"}, {"+": [{"var": "a"}, {"var": "b"}, {"var": "z"}]}]}]}""", data)
    )
  }

  check("reduce exposes current and accumulator as plain paths, as metakit merged them") {
    val data = """{"votes": [{"vote": 2}, {"vote": 3}]}"""
    expect
      .same(ok("5"), result("""{"reduce": [{"var": "votes"}, {"+": [{"var": "accumulator"}, {"var": "current.vote"}]}, 0]}""", data))
      .and(
        expect
          .same(ok("5"), result("""{"reduce": [{"var": "votes"}, {"+": [{"var": "$accumulator"}, {"var": "$current.vote"}]}, 0]}""", data))
      )
  }

  check("missing resolves like a plain path: inside a callback, the element first") {
    val data = """{"top": 1, "xs": [{"a": 1}, {}]}"""
    expect.same(ok("""[[], ["a"]]"""), result("""{"map": [{"var": "xs"}, {"missing": ["a", "top"]}]}""", data))
  }

  check("a path the element and the data both hold is flagged, once; unambiguous reads are not, and cost the same") {
    val data = """{"x": 1, "items": [{"x": 2}, {"x": 3}], "ys": [{"y": 1}]}"""
    val plain = """{"map": [{"var": "items"}, {"var": "x"}]}"""
    val explicit = """{"map": [{"var": "items"}, {"var": "$current.x"}]}"""
    expect
      .same(Vector(Warning.AmbiguousPath(Preview.of("x"))), eval(plain, data).warnings)
      .and(expect.same(Vector.empty[Warning], eval("""{"map": [{"var": "ys"}, {"var": "y"}]}""", data).warnings))
      .and(expect.same(Vector.empty[Warning], eval(explicit, data).warnings))
      .and(expect.same(eval(plain, data, driver = Config.Driver.Recursive), eval(plain, data)))
      .and {
        // conformance.md §8: a long ambiguous path is held as a preview
        val k = "x" * 4096
        val long = eval(s"""{"map": [{"var": "items"}, {"var": "$k"}]}""", s"""{"$k": 1, "items": [{"$k": 2}]}""").warnings
        expect.same(Vector(Warning.AmbiguousPath(Preview.of(k))), long).and(expect(long.toString.length <= 256, long.toString))
      }
      .and(expect.same(ok("[2, 3]"), eval(plain, data).result))
  }

  // ---- computed paths (H1)

  check("a computed text path is read as a var path; an array path is exact segments, so a key may hold a dot") {
    val data = """{"balances": {"alice": 5}, "who": "alice", "m": {"x.y": 1, "x": {"y": 2}}, "xs": [7, 8]}"""
    val env = Map("ordinal" -> CInt(9))
    expect
      .same(ok("5"), result("""{"var": {"cat": ["balances.", {"var": "who"}]}}""", data))
      .and(expect.same(ok("5"), result("""{"var": [["balances", {"var": "who"}]]}""", data)))
      .and(expect.same(ok("1"), result("""{"var": [["m", "x.y"]]}""", data)))
      .and(expect.same(ok("2"), result("""{"var": {"literal": "m.x.y"}}""", data)))
      .and(expect.same(ok("8"), result("""{"var": [["xs", 1]]}""", data)))
      .and(expect.same(ok("0"), result("""{"var": [{"cat": ["balances.", "bob"]}, 0]}""", data)))
      .and(expect.same(ok("9"), result("""{"var": {"cat": ["$", "ordinal"]}}""", data, env)))
      .and(expect.same(ok("null"), result("""{"var": [["$ordinal"]]}""", data, env)))
  }

  check("cat and join name a rational with no decimal form by its size, never its digits (conformance.md §2)") {
    val n = "1" + "0" * 999 + "1"
    List(Op.Cat -> s"""{"cat": [{"/": [$n, 3]}]}""", Op.Join -> s"""{"join": [[{"/": [$n, 3]}], ""]}""").map {
      case (op, p) =>
        result(p).left.toOption.fold(failure(s"$p renders")) { e =>
          expect
            .same(JlvmError.Arithmetic(op, JlvmError.ArithmeticReason.NonTerminatingDecimal(false, 3322, 2)), e)
            .and(expect(!e.message.contains("0000000000"), s"no digits: ${e.message}"))
            .and(expect(e.message.contains("a rational of 3322/2 bits"), e.message))
        }
    }.reduce(_ and _)
  }

  check("a negative rational with no decimal form is named by its sign and its numerator's magnitude (conformance.md §8)") {
    // -1 and -4 have 1 and 3 bits of magnitude (Java's bitLength gives them 0 and 2)
    List("-1" -> 1, "-4" -> 3, "-5" -> 3).map {
      case (numerator, bits) =>
        expect.same(
          Left(JlvmError.Arithmetic(Op.Cat, JlvmError.ArithmeticReason.NonTerminatingDecimal(true, bits, 2))),
          result(s"""{"cat": [{"/": [$numerator, 3]}]}""")
        )
    }.reduce(_ and _)
  }

  check("a computed path of the wrong kind or form is an error") {
    def kind(r: Either[JlvmError, CanonicalValue]) = r.left.toOption.map(_.kind)
    expect
      .same(Some(JlvmErrorKind.Type), kind(result("""{"var": {"+": [1, 2]}}""")))
      .and(expect.same(Some(JlvmErrorKind.Type), kind(result("""{"var": [[true]]}"""))))
      .and(expect.same(Some(JlvmErrorKind.Domain), kind(result("""{"var": {"cat": ["a", "..b"]}}"""))))
  }

  check("a computed path costs its expression, its parsing, then the access and its segments") {
    val data = """{"a": {"b": 1}}"""
    // text: the literal path, parsing it at split's rate per unit of its weight, then the static path's access and segments
    val parsing = S.cost(Op.Split).perUnit.value * value("\"a.b\"").weight
    // an array of segments needs no parsing: it pays the access and its segments before they are converted
    val segments = """{"var": [["a", {"literal": "b"}]]}"""
    expect
      .same(
        eval("""{"var": "a.b"}""", data).gasUsed.value + S.literal.value + parsing,
        eval("""{"var": {"literal": "a.b"}}""", data).gasUsed.value
      )
      .and(
        expect.same(
          eval("""{"var": "a.b"}""", data).gasUsed.value + S.literal.value + 2 * S.literal.value + S.element.value * 2,
          eval(segments, data).gasUsed.value
        )
      )
  }

  // ---- spreading, decided by the syntax

  check("a variadic operation with a non-array argument takes the elements of its value") {
    val data = """{"balances": {"a": 3, "b": 4}, "xs": [3, 1, 4], "parts": ["x", "y"], "maps": [{"a": 1}, {"b": 2}], "n": 5}"""
    expect
      .same(ok("7"), result("""{"+": {"values": {"var": "balances"}}}""", data))
      .and(expect.same(ok("0"), result("""{"+": {"values": {}}}""", data)))
      .and(expect.same(ok("12"), result("""{"*": {"var": "xs"}}""", data)))
      .and(expect.same(ok("4"), result("""{"max": {"var": "xs"}}""", data)))
      .and(expect.same(ok("\"xy\""), result("""{"cat": {"var": "parts"}}""", data)))
      .and(expect.same(ok("""{"a": 1, "b": 2}"""), result("""{"merge": {"var": "maps"}}""", data)))
      .and(expect(result("""{"+": [{"var": "xs"}]}""", data).isLeft, "the bracketed form never spreads"))
      .and(expect(result("""{"+": {"var": "n"}}""", data).isLeft, "a spread needs an array"))
      .and(expect(Parser.parse("""{"+": 3}""").flatMap(Compiled(_)).isLeft, "a literal that is no array does not compile"))
      .and(expect(Parser.parse("""{"+": {"a": 1, "b": 2}}""").flatMap(Compiled(_)).isLeft, "nor does an object"))
  }

  // ---- surface forms

  check("object constructs maps with any keys; _ keys are data; the SDK aliases evaluate") {
    val data = """{"m": {"a": 1}}"""
    expect
      .same(ok("""{"count": 3}"""), result("""{"object": {"count": {"+": [1, 2]}}}"""))
      .and(
        expect
          .same(ok("""{"_result": {"error": "no", "valid": true}}"""), result("""{"_result": {"valid": {"==": [1, 1]}, "error": "no"}}"""))
      )
      .and(expect.same(ok("1"), result("""{"getKey": [{"var": "m"}, "a"]}""", data)))
      .and(expect.same(ok("""{"a": 1, "b": 2}"""), result("""{"setKey": [{"var": "m"}, "b", 2]}""", data)))
      .and(expect.same(ok("{}"), result("""{"deleteKey": [{"var": "m"}, "a"]}""", data)))
      .and(expect.same(ok("1"), result("""{"size": {"var": "m"}}""", data)))
  }

  // ---- algebraic and ordering properties (metakit PropertyBasedSuite, CanonicalOrderingLocaleSuite)

  check("boolean algebra over and, or and !; truthiness of null, zero and nonzero numbers") {
    val pairs = for {
      x <- List(true, false)
      y <- List(true, false)
    } yield (x, y)
    val algebra = pairs.foldLeft(success) {
      case (acc, (x, y)) =>
        acc
          .and(expect.same(ok(s"$x"), result(s"""{"!": {"!": $x}}""")))
          .and(expect.same(result(s"""{"and": [$x, $y]}"""), result(s"""{"and": [$y, $x]}""")))
          .and(expect.same(result(s"""{"or": [$x, $y]}"""), result(s"""{"or": [$y, $x]}""")))
          .and(expect.same(result(s"""{"!": {"and": [$x, $y]}}"""), result(s"""{"or": [{"!": $x}, {"!": $y}]}""")))
          .and(expect.same(result(s"""{"!": {"or": [$x, $y]}}"""), result(s"""{"and": [{"!": $x}, {"!": $y}]}""")))
    }
    algebra
      .and(expect.same(ok("false"), result("""{"!!": [null]}""")))
      .and(expect.same(ok("false"), result("""{"!!": [0]}""")))
      .and(expect.same(ok("true"), result("""{"!!": [1]}""")))
      .and(expect.same(ok("true"), result("""{"!!": [-1]}""")))
      .and(expect.same(ok("true"), result("""{"!!": [-0.5]}""")))
  }

  test("map preserves length; filter keeps order and never lengthens") { jlvm =>
    given Jlvm = jlvm
    forall(Gen.listOf(Gen.choose(-50, 50))) { ns =>
      val data = s"""{"xs": ${ns.mkString("[", ", ", "]")}}"""
      expect
        .same(ok(ns.mkString("[", ", ", "]")), result("""{"map": [{"var": "xs"}, {"var": "$current"}]}""", data))
        .and(
          expect.same(
            ok(ns.filter(_ > 0).mkString("[", ", ", "]")),
            result("""{"filter": [{"var": "xs"}, {">": [{"var": "$current"}, 0]}]}""", data)
          )
        )
    }
  }

  /** The operations listing a map's members, each listing them as its own kind of element. */
  private enum Listing(val op: Op) {
    case Keys extends Listing(Op.Keys)
    case Values extends Listing(Op.Values)
    case Entries extends Listing(Op.Entries)
  }

  // The singleton is metakit's {"only": null}: null values are dropped (jlvm.md 8 #18), so it is the empty map.
  check("keys, values and entries ignore insertion order, on every driver, at equal gas") {
    def text(s: String): CanonicalValue = CanonicalValue.text(s).fixture
    def expected(listing: Listing, sorted: List[(String, Int)]): CanonicalValue =
      CanonicalValue
        .array(sorted.toVector.map {
          case (k, n) =>
            listing match {
              case Listing.Keys    => text(k)
              case Listing.Values  => CInt(n)
              case Listing.Entries => CanonicalValue.array(Vector(text(k), CInt(n))).fixture
            }
        })
        .fixture
    def runAll(listing: Listing, input: CanonicalValue): List[Outcome] = {
      val data = CanonicalValue.map(List("input" -> input)).fixture
      val p = program(s"""{"${listing.op.wire}": {"var": "input"}}""")
      Config.Driver.values.toList.map(d => summon[Jlvm].evaluate(p, data, Map.empty, Config(schedule = OpsOnly, driver = d)))
    }
    // every order gives the sorted result
    def orders(listing: Listing, sorted: List[(String, Int)], perms: List[List[(String, Int)]]): Expectations = {
      val outcomes = perms.flatMap(p => runAll(listing, CanonicalValue.map(p.map { case (k, n) => k -> CInt(n) }).fixture))
      expect
        .same(outcomes.map(_ => Right(expected(listing, sorted))), outcomes.map(_.result))
        .and(expect.same(1, outcomes.map(_.gasUsed).distinct.size))
    }
    val five = List("alpha" -> 50, "bravo" -> 10, "charlie" -> 40, "delta" -> 20, "echo" -> 30)
    val wide = (0 until 128).toList.map(i => f"key-$i%03d" -> (i * 53) % 128)
    val rotations = wide.indices.toList.flatMap { i =>
      val r = wide.drop(i) ++ wide.take(i)
      List(r, r.reverse)
    }
    val drivers = Config.Driver.values.toList
    Listing.values.toList.foldLeft(expect.same(120, five.permutations.size)) { (acc, listing) =>
      acc
        .and(orders(listing, five, five.permutations.toList))
        .and(orders(listing, wide, rotations))
        .and(expect.same(drivers.map(_ => ok("[]")), runAll(listing, value("{}")).map(_.result)))
        .and(expect.same(drivers.map(_ => ok("[]")), runAll(listing, value("""{"only": null}""")).map(_.result)))
    }
  }

  // ---- gas

  private val S = GasSchedule.V3
  private def add = S.cost(Op.Add)

  /** `+`'s size charge on these arguments: per unit of weight, and per operand. */
  private def addSized(args: CanonicalValue*): Long = S.sized(Op.Add, args.toVector).value
  private val one = CanonicalValue.CInt(1)
  private val two = CanonicalValue.CInt(2)

  check("gas follows the schedule: base, then arguments, then the size charge") {
    // + base; two literals; size: per unit of weight 1 + weight 1, per operand, and no rational term for integers
    val sum = add.base.value + 2 * S.literal.value + addSized(one, two)
    expect
      .same(Gas(sum), eval("""{"+": [1, 2]}""").gasUsed)
      .and(expect.same(Gas(S.varAccess.value + S.perPathSegment.value * 2), eval("""{"var": "a.b"}""", """{"a": {"b": 1}}""").gasUsed))
  }

  check("failures report the gas they used; running out uses the whole limit") {
    // "x" weighs 2: one node plus one byte
    val sum = add.base.value + 2 * S.literal.value + addSized(one, two)
    val x = CanonicalValue.text("x").fixture
    val failed = eval("""{"+": [1, "x"]}""")
    val starved = eval("""{"+": [1, 2]}""", limit = sum - 1)
    expect(failed.result.isLeft, "type error")
      .and(expect.same(Gas(add.base.value + 2 * S.literal.value + addSized(one, x)), failed.gasUsed))
      .and(expect.same(Gas(sum - 1), starved.gasUsed))
      .and(expect.same(Left(JlvmError.OutOfGas(sum, sum - 1)), starved.result))
  }

  check("an untaken branch costs nothing") {
    val cheap = eval("""{"if": [true, 1, {"+": [1, 2, 3, 4, 5]}]}""").gasUsed
    val dear = eval("""{"if": [false, 1, {"+": [1, 2, 3, 4, 5]}]}""").gasUsed
    expect(cheap.value < dear.value, s"$cheap < $dear")
  }

  check("callbacks pay per element up front, and per run") {
    val one = eval("""{"map": [[1], {"var": "$current"}]}""").gasUsed.value
    val two = eval("""{"map": [[1, 1], {"var": "$current"}]}""").gasUsed.value
    // one more literal element (literal + element), one more per-element charge, one more run (run + var + its name)
    val element = S.literal.value + S.element.value
    val run = S.callbackRun.value + S.varAccess.value + S.perPathSegment.value
    expect.same(element + S.cost(Op.Map).perUnit.value + run, two - one)
  }

  check("a program costing exactly the limit succeeds; one gas less runs out, on every driver") {
    val sum = add.base.value + 2 * S.literal.value + addSized(one, two)
    Config.Driver.values.toList.foldLeft(success) { (acc, d) =>
      val exact = eval("""{"+": [1, 2]}""", driver = d, limit = sum)
      val short = eval("""{"+": [1, 2]}""", driver = d, limit = sum - 1)
      acc
        .and(expect.same(ok("3"), exact.result))
        .and(expect.same(Gas(sum), exact.gasUsed))
        .and(expect.same(Left(JlvmError.OutOfGas(sum, sum - 1)), short.result))
        .and(expect.same(Gas(sum - 1), short.gasUsed))
    }
  }

  check("running out inside a callback: the per-element charge is taken before any body runs") {
    val data = s"""{"xs": ${List.fill(100)("1").mkString("[", ", ", "]")}}"""
    // {"var": "xs"}: one segment, no enclosing frame
    val read = S.varAccess.value + S.perPathSegment.value
    def starve(op: Op, program: String): Expectations = {
      val upfront = S.cost(op).base.value + read + S.cost(op).perUnit.value * 100
      val firstRun = upfront + S.callbackRun.value
      val beforeBodies = eval(program, data, limit = upfront - 1)
      val midway = eval(program, data, limit = upfront + 500)
      expect
        .same(Left(JlvmError.OutOfGas(upfront, upfront - 1)), beforeBodies.result)
        .and(expect.same(Gas(upfront - 1), beforeBodies.gasUsed))
        .and(expect.same(Left(JlvmError.OutOfGas(firstRun, firstRun - 1)), eval(program, data, limit = firstRun - 1).result))
        .and(
          expect(
            midway.result match {
              case Left(JlvmError.OutOfGas(_, available)) => available == upfront + 500
              case _                                      => false
            },
            s"${op.wire}: out of gas partway through the bodies, got ${midway.result}"
          )
        )
        .and(expect.same(Gas(upfront + 500), midway.gasUsed))
    }
    starve(Op.Map, """{"map": [{"var": "xs"}, {"+": [{"var": "$current"}, 1]}]}""")
      .and(starve(Op.Filter, """{"filter": [{"var": "xs"}, {">": [{"var": "$current"}, 0]}]}"""))
  }

  check("size charges grow with the weight of the arguments, not with the result") {
    // the input comes through var, whose charge does not depend on the value: the difference is the size term alone
    def grows(op: Op, program: String, small: String, large: String, uses: Int = 1): Expectations = {
      val gs = eval(program, s"""{"x": $small}""").gasUsed.value
      val gl = eval(program, s"""{"x": $large}""").gasUsed.value
      val expected = S.sized(op, Vector.fill(uses)(value(large))).value - S.sized(op, Vector.fill(uses)(value(small))).value
      expect(gl > gs, s"${op.wire}: $gl > $gs").and(expect.same(expected, gl - gs))
    }
    val a100 = "\"" + "a" * 100 + "\""
    val five = """{"a": 1, "b": 2, "c": 3, "d": 4, "e": 5}"""
    val long = s"""{"x": "${"x" * 1000}"}"""
    grows(Op.Join, """{"join": [{"var": "x"}, ","]}""", """["a", "b", "c"]""", s"""[$a100, $a100, $a100]""")
      .and(grows(Op.Substr, """{"substr": [{"var": "x"}, 0, 5]}""", "\"" + "x" * 10 + "\"", "\"" + "x" * 1000 + "\""))
      .and(grows(Op.Values, """{"values": [{"var": "x"}]}""", """{"a": 1}""", five))
      .and(grows(Op.Keys, """{"keys": [{"var": "x"}]}""", """{"a": 1}""", five))
      .and(grows(Op.Entries, """{"entries": [{"var": "x"}]}""", """{"a": 1}""", five))
      .and(grows(Op.Flatten, """{"flatten": [{"var": "x"}]}""", "[[1]]", "[[1, 2, 3, 4, 5]]"))
      .and(grows(Op.Unique, """{"unique": [{"var": "x"}]}""", "[1, 2]", (1 to 20).mkString("[", ", ", "]")))
      .and(grows(Op.Intersect, """{"intersect": [{"var": "x"}, {"var": "x"}]}""", "[1]", (1 to 10).mkString("[", ", ", "]"), uses = 2))
      // metakit priced substr by the length of its result; here only the arguments' weight counts
      .and(
        expect.same(
          eval("""{"substr": [{"var": "x"}, 0, 5]}""", long).gasUsed,
          eval("""{"substr": [{"var": "x"}, 0, 500]}""", long).gasUsed
        )
      )
  }

  check("bls_aggregate_verify pays one per-element charge per key and the message by weight, before verifying") {
    val bls = S.cost(Op.BlsAggregateVerify)
    val read = S.varAccess.value + S.perPathSegment.value
    val pk = "\"0x" + "00" * 48 + "\""
    val sig = "\"0x" + "00" * 96 + "\""
    def run(n: Int): Outcome =
      eval(
        """{"bls_aggregate_verify": [{"var": "pks"}, {"var": "msg"}, {"var": "sig"}]}""",
        s"""{"pks": ${List.fill(n)(pk).mkString("[", ", ", "]")}, "msg": "0xabcd", "sig": $sig}"""
      )
    val two = run(2)
    val three = run(3)
    // the keys count their elements and the signature 1; the message pays the hashing rate on its weight (2 bytes: 3)
    expect
      .same(bls.perUnit.value, three.gasUsed.value - two.gasUsed.value)
      .and(expect.same(Gas(bls.base.value + 3 * read + bls.perUnit.value * (3 + 1) + 3), three.gasUsed))
      .and(
        expect(
          three.result match {
            case Left(JlvmError.OutOfGas(_, _)) => false
            case _                              => true
          },
          s"not out of gas: ${three.result}"
        )
      )
  }

  check("bn254_pairing pays its size charge before the pairing runs") {
    val pairing = S.cost(Op.Bn254Pairing)
    // the right sizes, but not points on the curve: the engine rejects them only if it runs
    val g1 = "0x" + "01" * 64
    val g2 = "0x" + "01" * 128
    val pairs = s"""[["$g1", "$g2"], ["$g1", "$g2"]]"""
    val program = """{"bn254_pairing": [{"var": "pairs"}]}"""
    val data = s"""{"pairs": $pairs}"""
    val total = pairing.base.value + S.varAccess.value + S.perPathSegment.value + pairing.perUnit.value * value(pairs).weight
    val full = eval(program, data)
    val starved = eval(program, data, limit = total - 1)
    expect(
      full.result match {
        case Left(JlvmError.Crypto(_, _)) => true
        case _                            => false
      },
      s"with enough gas the pairing runs and rejects the points: ${full.result}"
    )
      .and(expect.same(Gas(total), full.gasUsed))
      .and(expect.same(Left(JlvmError.OutOfGas(total, total - 1)), starved.result))
      .and(expect.same(Gas(total - 1), starved.gasUsed))
  }

  // ---- stack safety

  check("long iterations run in constant stack on every driver") {
    val xs = CanonicalValue.array(Vector.tabulate(20000)(i => CInt(i))).fixture
    val p = program("""{"reduce": [{"var": "xs"}, {"+": [{"var": "$accumulator"}, {"var": "$current"}]}, 0]}""")
    val data = CanonicalValue.map(List("xs" -> xs)).fixture
    val outcomes =
      Config.Driver.values.toList.map(d =>
        summon[Jlvm].evaluate(p, data, Map.empty, Config(limit = GasLimit(Gas(10000000L)), schedule = OpsOnly, driver = d))
      )
    expect
      .same(List.fill(Config.Driver.values.size)(Right(CInt(20000L * 19999L / 2))), outcomes.map(_.result))
      .and(expect.same(1, outcomes.distinct.size))
  }

  check("programs nest as deep as their canonical form allows (127 operations), checked without recursion; deeper is Limit") {
    def nots(n: Int) = (1 to n).foldLeft[Expr](Expr.Lit(CNull))((e, _) => Expr.Apply(Op.Not, Vector(e)))
    def isLimit(r: Either[JlvmError, ?]) = r match {
      case Left(JlvmError.Limit(_)) => true
      case _                        => false
    }
    val legal = Program.from(nots(127))
    val text = Parser.render(legal.fixture)
    expect(isLimit(Program.from(nots(100000))), "far too deep")
      .and(expect(isLimit(Program.from(nots(128))), "one operation past the canonical bound"))
      .and(expect(legal.flatMap(Parser.id[xyz.kd5ujc.core.hash.Sha256]).isRight, "the deepest legal program has an identity"))
      .and(expect.same(legal, text.flatMap(Parser.parse(_))))
      .and(expect(isLimit(Parser.parse("[" * 300 + "]" * 300)), "too-deep text is Limit too"))
      .and(expect.same(Right(True), legal.flatMap(p => summon[Jlvm].evaluate(p, CNull, Map.empty, Config(schedule = OpsOnly)).result)))
  }

  // metakit capped evaluation depth at run time (ParityWave2Suite); here the bound is on the program's canonical form
  // (jlvm.md 1, 8 #22): an operation takes two levels and the program record one, within 256.
  check(
    "the depth bound is static: callback bodies, let bindings and untaken branches all count, and a text past it is Limit after its bytes' charges"
  ) {
    def nots(k: Int, leaf: Expr): Expr = (1 to k).foldLeft(leaf)((e, _) => ap(Op.Not, e))
    def isLimit(r: Either[JlvmError, ?]) = r match {
      case Left(JlvmError.Limit(_)) => true
      case _                        => false
    }
    val yes = Expr.Lit(True)
    val one = Expr.Lit(CanonicalValue.array(Vector(CInt(1))).fixture)
    // map record (2) over its body: k operations over a var (2k + 1)
    def mapBody(k: Int): Expr = ap(Op.Map, one, nots(k, v("")))
    // the binding list's two arrays (2 each) sit between let and the binding
    def letBinding(k: Int): Expr =
      ap(Op.Let, Expr.Arr(Vector(Expr.Arr(Vector(Expr.Lit(CanonicalValue.text("x").fixture), nots(k, yes))))), v("$x"))
    def untaken(k:   Int): Expr = ap(Op.If, yes, lit(1), nots(k, yes))
    def bracketed(k: Int): String = """{"!": [""" * k + "true" + "]}" * k
    def deep(limit: Long): Outcome =
      JlvmVectors.run(summon[Jlvm], JlvmVectors.Input("deep", bracketed(128), "null", scala.None, scala.None, Some(limit), scala.None))
    // jlvm.md section 7: the program's and the data's lengths are charged before either is read, so a limit short of
    // them is OutOfGas, the whole limit used; within them the text is read and refused, with no operation's charge
    val programBytes = IoCharges.V3.program(bracketed(128).length.toLong)
    val lengths = programBytes + IoCharges.V3.data("null".length.toLong)
    expect(Program.from(mapBody(126)).isRight, "a callback body at the bound")
      .and(expect(isLimit(Program.from(mapBody(127))), "one deeper"))
      .and(expect(Program.from(letBinding(124)).isRight, "a let binding at the bound"))
      .and(expect(isLimit(Program.from(letBinding(125))), "one deeper"))
      .and(expect(Program.from(untaken(126)).isRight, "an untaken branch at the bound"))
      .and(expect(isLimit(Program.from(untaken(127))), "an untaken branch one deeper still counts"))
      .and(expect(Parser.parse(bracketed(127)).flatMap(Parser.id[xyz.kd5ujc.core.hash.Sha256]).isRight, "127 bracketed operations"))
      .and(expect(isLimit(Parser.parse(bracketed(128))), "128: the canonical form does not fit"))
      .and(expect(isLimit(Parser.parse(bracketed(200))), "200: the text itself is too deep"))
      // a length is measured only as far as the gas left pays for: `required` names one byte past it, 208 at 1 gas
      .and(expect.same(Outcome(Gas(1L), Left(JlvmError.OutOfGas(IoCharges.V3.programByte.value, 1L))), deep(1L)))
      .and(
        expect.same(Outcome(Gas(lengths.value - 1L), Left(JlvmError.OutOfGas(lengths.value, lengths.value - 1L))), deep(lengths.value - 1L))
      )
      .and(expect(isLimit(deep(lengths.value).result), s"Limit once the lengths are paid for: ${deep(lengths.value).result}"))
      .and(expect.same(Parser.parse(bracketed(128)).swap.toOption.map(e => Outcome(lengths, Left(e))), Some(deep(lengths.value))))
  }

  // ---- the two drivers agree

  private val dataJson = """{"n": 7, "xs": [3, 1, 4, 1, 5], "name": "jlvm", "o": {"k": 2}, "rs": [{"n": 1}, {"m": 2}, 4]}"""

  private def lit(i:  Int): Expr = Expr.Lit(CInt(i))
  private def text(s: String): Expr = Expr.Lit(CanonicalValue.text(s).fixture)
  private def v(path: String): Expr = Expr.Var(VarRef.parse(path).fixture, scala.None)
  private def ap(op:  Op, args: Expr*): Expr = Expr.Apply(op, args.toVector)

  /** Mostly well-typed numeric programs, with enough ill-typed and failing ones to compare errors too. */
  private def expr(depth: Int, bound: List[String]): Gen[Expr] = {
    val leaf: Gen[Expr] = Gen.frequency(
      4 -> Gen.choose(-3, 9).map(lit),
      2 -> Gen.const(v("n")),
      1 -> Gen.oneOf(v("o.k"), v("missing"), v("name"), v("m")),
      3 -> (if (bound.isEmpty) Gen.const(v("n")) else Gen.oneOf(bound).map(b => v("$" + b)))
    )
    if (depth <= 0) leaf
    else {
      val sub = expr(depth - 1, bound)
      val inner = expr(depth - 1, "current" :: "index" :: bound)
      Gen.frequency(
        3 -> leaf,
        4 -> Gen.zip(Gen.oneOf(Op.Add, Op.Sub, Op.Mul, Op.Min, Op.Max, Op.Div, Op.Mod), sub, sub).map { case (o, a, b) => ap(o, a, b) },
        2 -> Gen.zip(Gen.oneOf(Op.Lt, Op.Ge, Op.Eq), sub, sub, sub, sub).map { case (o, a, b, t, e) => ap(Op.If, ap(o, a, b), t, e) },
        1 -> Gen.zip(Gen.oneOf(Op.And, Op.Or, Op.Default), sub, sub).map { case (o, a, b) => ap(o, a, b) },
        2 -> Gen.zip(sub, expr(depth - 1, "x" :: bound)).map {
          case (a, body) => ap(Op.Let, Expr.Arr(Vector(Expr.Arr(Vector(Expr.Lit(CanonicalValue.text("x").fixture), a)))), body)
        },
        2 -> inner.map(body => ap(Op.Reduce, v("xs"), ap(Op.Add, v("$accumulator"), body), lit(0))),
        1 -> inner.map(body => ap(Op.Count, v("xs"), ap(Op.Gt, body, lit(2)))),
        1 -> inner.map(body => ap(Op.Length, ap(Op.Map, v("xs"), body))),
        1 -> inner.map(body => ap(Op.Some, v("xs"), ap(Op.Lt, body, lit(3)), lit(2))),
        1 -> inner.map(body => ap(Op.Length, ap(Op.Filter, v("rs"), body))),
        1 -> Gen
          .zip(Gen.oneOf(Op.Add, Op.Mul, Op.Min, Op.Max), Gen.oneOf(Gen.const(v("xs")), inner.map(b => ap(Op.Map, v("rs"), b))))
          .map { case (o, a) => Expr.Spread(o, a) },
        1 -> sub.map(i => Expr.VarAt(Expr.Arr(Vector(Expr.Lit(CanonicalValue.text("xs").fixture), i)), scala.None)),
        // the charge points of the metering fixes: folds of three or more operands, rendering and separators, paths
        // parsed at run time (inside callbacks too, where they search the frames)
        1 -> Gen.zip(Gen.oneOf(Op.Add, Op.Mul), sub, sub, sub).map { case (o, a, b, c) => ap(o, a, b, c) },
        1 -> Gen.zip(sub, sub).map { case (a, b) => ap(Op.Length, ap(Op.Join, Expr.Arr(Vector(a, b, Expr.Lit(CNull))), text(", "))) },
        1 -> Gen
          .oneOf("o.k", "n", "xs.1", "rs.0.n", "$current")
          .map(p => Expr.VarAt(Expr.Lit(CanonicalValue.text(p).fixture), Some(CInt(0)))),
        1 -> inner.map(body => ap(Op.Count, v("rs"), ap(Op.Gt, ap(Op.Length, ap(Op.Missing, text("n"), text("m"), text("o.k"))), body)))
      )
    }
  }

  /** Depth at most 5, a few canonical levels per level: far inside Program.from's bounds, by construction. */
  private val programs: Gen[Expr] = Gen.choose(1, 5).flatMap(expr(_, Nil))

  /** A tree Program.from rejects is a failure of the generator, raised with its refusal (the property reports the tree). */
  private def accepted(e: Expr)(f: Program => Expectations): Expectations =
    f(Program.from(e).fixtureAt("a generated tree Program.from must accept"))

  private val limits: Gen[Long] = Gen.frequency(1 -> Gen.choose(0L, 300L), 1 -> Gen.const(GasLimit.Default.amount.value))

  test("all three drivers agree on value, error, gas and warnings, at every gas limit") { jlvm =>
    given Jlvm = jlvm
    val data = value(dataJson)
    forall(Gen.zip(programs, limits)) {
      case (e, limit) =>
        accepted(e) { p =>
          val run = (d: Config.Driver) =>
            summon[Jlvm].evaluate(p, data, Map.empty, Config(limit = GasLimit(Gas(limit)), schedule = OpsOnly, driver = d))
          val reference = run(Config.Driver.Recursive)
          expect.same(reference, run(Config.Driver.StackMachine)).and(expect.same(reference, run(Config.Driver.Direct)))
        }
    }
  }

  check("the agreement property is not vacuous: most generated programs succeed, some fail, some run out of gas") {
    val data = value(dataJson)
    val sample = Gen.listOfN(600, Gen.zip(programs, limits)).pureApply(Gen.Parameters.default, Seed(20261030L))
    val built = sample.map { case (e, limit) => Program.from(e).map(_ -> limit) }
    val rejected = built.collect { case Left(err) => err }
    val outcomes = built.collect {
      case Right((p, limit)) => summon[Jlvm].evaluate(p, data, Map.empty, Config(limit = GasLimit(Gas(limit)), schedule = OpsOnly)).result
    }
    val succeeded = outcomes.count(_.isRight)
    val starved = outcomes.count {
      case Left(JlvmError.OutOfGas(_, _)) => true
      case _                              => false
    }
    val failed = outcomes.size - succeeded - starved
    expect(rejected.isEmpty, s"the generator built trees Program.from rejects: ${rejected.take(3)}")
      .and(expect(succeeded * 100 >= outcomes.size * 35, s"succeeded $succeeded of ${outcomes.size}"))
      .and(expect(starved >= 30, s"out of gas $starved"))
      .and(expect(failed >= 30, s"other errors $failed"))
  }
}
