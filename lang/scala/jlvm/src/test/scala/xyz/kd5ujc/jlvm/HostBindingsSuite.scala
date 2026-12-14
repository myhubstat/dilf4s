package xyz.kd5ujc.jlvm

import cats.effect.{IO, Resource}

import scala.collection.immutable.TreeMap

import xyz.kd5ujc.core.canonical.CanonicalValue.{CInt, CNull}
import xyz.kd5ujc.core.canonical.{CanonicalValue, Preview}
import xyz.kd5ujc.jlvm.JlvmError.{LimitReason, MalformedReason}
import xyz.kd5ujc.test.fixture

import weaver.{Expectations, IOSuite}

/**
 * The host bindings are read as given and never merged (jlvm.md section 4.1): before an evaluation compiles or runs,
 * with no gas used, a limit over the maximum is `Limit`, then a name given twice is `DuplicateBinding`, then a name that
 * is not text is `BindingName`, the first such name in code-point order; only then is the program compiled. The
 * bindings are traversed once, and none past a name's second appearance.
 */
object HostBindingsSuite extends IOSuite {
  override type Res = Jlvm
  override def sharedResource: Resource[IO, Jlvm] = Resource.eval(Jlvm.load[IO])

  private def program(json: String): Program = Parser.parse(json).fixture

  private val readA = program("""{"var": "$a"}""")
  // compiles to Malformed(BindingName("a.b")): a let name with '.'
  private val uncompilable = program("""{"let": [[["a.b", 1]], 1]}""")
  private val refusedLet = JlvmError.Malformed(MalformedReason.BindingName(Preview.of("a.b")))

  private val duplicate = JlvmError.Malformed(MalformedReason.DuplicateBinding)
  private def notText(name: String) = JlvmError.Malformed(MalformedReason.BindingName(Preview.of(name)))

  /** `p` evaluated directly and once compiled (when it compiles), under `limit`. */
  private def both(jlvm: Jlvm, p: Program, env: Iterable[(String, CanonicalValue)], limit: Long): List[(String, Outcome)] =
    ("program" -> jlvm.evaluate(p, CNull, env, Config(limit = GasLimit.of(limit)))) ::
    Compiled(p).toOption.toList.map(c => "compiled" -> jlvm.evaluate(c, CNull, env, Config(limit = GasLimit.of(limit))))

  private def refused(what: String, e: JlvmError, outcomes: List[(String, Outcome)]): Expectations =
    outcomes.map {
      case (entry, o) => expect.same(Outcome(Gas.Zero, Left(e)), o).and(expect(o.gasUsed == Gas.Zero, s"$what, $entry: no gas"))
    }
      .reduce(_ and _)

  // an ordering that tells apart two strings of the same text, the first before the second, so a map holds both
  private val (first, second) = (String.valueOf(Array('a')), String.valueOf(Array('a')))
  private val byIdentity: Ordering[String] = (a, b) =>
    (a.compareTo(b), a eq b, a eq first) match {
      case (0, true, _)   => 0
      case (0, false, f)  => if (f) -1 else 1
      case (byText, _, _) => byText
    }

  test("a name given twice is DuplicateBinding, never merged, before the program is compiled or run") { jlvm =>
    IO {
      val twice = TreeMap(first -> CInt(1), second -> CInt(2))(using byIdentity)
      val entries = Vector("a" -> CInt(1), "b" -> CNull, "a" -> CInt(2))
      expect
        .same(2, twice.size)
        .and(refused("a map holding a name twice", duplicate, both(jlvm, readA, twice, GasLimit.Default.requested)))
        .and(refused("entries giving a name twice", duplicate, both(jlvm, readA, entries, GasLimit.Default.requested)))
        .and(refused("before the program is compiled", duplicate, both(jlvm, uncompilable, entries, GasLimit.Default.requested)))
        // the limit is checked first
        .and(refused("after the limit", JlvmError.Limit(LimitReason.NegativeGas(-1)), both(jlvm, readA, entries, -1)))
        // a duplicate before a name that is not text, whatever their order
        .and(
          refused(
            "before a name that is not text",
            duplicate,
            both(jlvm, readA, Vector("\ud800" -> CNull) ++ entries, GasLimit.Default.requested)
          )
        )
    }
  }

  test("a name that is not text is BindingName, the first in code-point order, before the program is compiled") { jlvm =>
    IO {
      // U+FF00 orders before U+1F600 by code point, after it by UTF-16 code unit (0xD83D)
      val (bmp, astral) = ("＀\ud800", "😀\ud800")
      val names = Vector("a" -> CInt(1), astral -> CNull, bmp -> CNull, "\udc00" -> CNull)
      expect
        .same(true, astral.compareTo(bmp) < 0)
        .and(expect.same(true, HostNames.Order.compare(bmp, astral) < 0))
        .and(refused("one name", notText("\ud800"), both(jlvm, readA, Map("\ud800" -> CNull), GasLimit.Default.requested)))
        .and(refused("the first in code-point order", notText("\udc00"), both(jlvm, readA, names, GasLimit.Default.requested)))
        .and(refused("of two", notText(bmp), both(jlvm, readA, names.take(3), GasLimit.Default.requested)))
        .and(refused("in any map order", notText(bmp), both(jlvm, readA, names.take(3).reverse, GasLimit.Default.requested)))
        .and(refused("before compiling", notText(bmp), both(jlvm, uncompilable, names.take(3), GasLimit.Default.requested)))
        .and(
          refused(
            "after the limit",
            JlvmError.Limit(LimitReason.GasRange(GasLimit.Max.requested + 1, GasLimit.Max.requested)),
            both(jlvm, readA, names, GasLimit.Max.requested + 1)
          )
        )
    }
  }

  /** Entries that can be traversed only once (a second traversal gives none), as an iterator a host wraps does. */
  private def once(entries: (String, CanonicalValue)*): Iterable[(String, CanonicalValue)] = {
    val it = entries.iterator
    new Iterable[(String, CanonicalValue)] { def iterator: Iterator[(String, CanonicalValue)] = it }
  }

  test("the bindings are traversed once, so the names checked are the names bound; none is read past a refused limit") { jlvm =>
    IO {
      val unread = once("a" -> CInt(7))
      expect
        .same(Right(CInt(7)), jlvm.evaluate(readA, CNull, once("a" -> CInt(7)), Config()).result)
        .and(
          expect.same(
            Outcome(Gas.Zero, Left(notText("\ud800"))),
            jlvm.evaluate(readA, CNull, once("a" -> CInt(7), "\ud800" -> CNull), Config())
          )
        )
        .and(
          expect.same(
            Outcome(Gas.Zero, Left(JlvmError.Limit(LimitReason.NegativeGas(-1)))),
            jlvm.evaluate(readA, CNull, unread, Config(limit = GasLimit.of(-1)))
          )
        )
        .and(expect(unread.iterator.hasNext, "the bindings are not read past a refused limit"))
    }
  }

  test("none is read past a name's second appearance, so a name given twice is refused before an unbounded tail") { jlvm =>
    IO {
      val twice = once("a" -> CInt(1), "a" -> CInt(2), "\ud800" -> CNull, "b" -> CNull)
      val unbounded = LazyList("a" -> CInt(1), "a" -> CInt(2)) #::: LazyList.from(0).map(i => s"n$i" -> CNull)
      expect
        .same(Outcome(Gas.Zero, Left(duplicate)), jlvm.evaluate(readA, CNull, twice, Config()))
        .and(expect.same(List("\ud800", "b"), twice.iterator.map(_._1).toList))
        .and(refused("before an unbounded tail", duplicate, both(jlvm, readA, unbounded, GasLimit.Default.requested)))
    }
  }

  test("names given once, as entries or a map, evaluate alike; a program that does not compile is refused after them") { jlvm =>
    IO {
      val entries = Vector("a" -> CInt(7), "b" -> CNull)
      val asMap = entries.toMap
      val run = jlvm.evaluate(readA, CNull, entries, Config())
      expect
        .same(Right(CInt(7)), run.result)
        .and(expect.same(run, jlvm.evaluate(readA, CNull, asMap, Config())))
        // the program and the data, given as values, are charged as their encodings before the program is compiled
        .and(
          expect.same(
            Outcome(IoCharges.V2.program(Parser.encode(uncompilable).fixture.size) + IoCharges.V2.data(1L), Left(refusedLet)),
            jlvm.evaluate(uncompilable, CNull, entries, Config())
          )
        )
    }
  }
}
