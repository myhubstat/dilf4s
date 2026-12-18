package xyz.kd5ujc.jlvm

import cats.Show
import cats.effect.{IO, Resource}

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalGens, CanonicalValue, Preview, ValueKind}
import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import weaver.IOSuite
import weaver.scalacheck.{CheckConfig, Checkers}

/** The data path walk ([[Values.at]]) and the conversion of a computed path, against their definitions. */
object PathWalkSuite extends IOSuite with Checkers {

  type Res = Jlvm
  def sharedResource: Resource[IO, Jlvm] = Resource.eval(Jlvm.load[IO])

  override def checkConfig: CheckConfig = CheckConfig.default.withMinimumSuccessful(500)

  /** The walk as first written: a regular expression for an index, and the path taken apart at every segment. */
  private val Decimal = "0|[1-9][0-9]{0,8}".r

  @tailrec
  private def reference(v: CanonicalValue, path: List[String]): CanonicalValue =
    path match {
      case seg :: rest =>
        v match {
          case CMap(m) =>
            m.get(seg) match {
              case Some(x) => reference(x, rest)
              case None    => CNull
            }
          case CArray(vs) =>
            Option.when(Decimal.matches(seg))(seg.toInt).filter(_ < vs.size) match {
              case Some(i) => reference(vs(i), rest)
              case None    => CNull
            }
          case _ => CNull
        }
      case Nil => v
    }

  /** Segments that are not, or are not quite, decimal indexes. */
  private val nearIndexes: List[String] = List(
    "",
    "00",
    "01",
    "007",
    "-0",
    "-1",
    "+1",
    " 1",
    "1 ",
    "1e0",
    "0x1",
    "\uff11", // FULLWIDTH DIGIT ONE
    "\u0663", // ARABIC-INDIC DIGIT THREE
    "/", // the code unit just below '0'
    ":", // the code unit just above '9'
    "999999999",
    "1000000000",
    "2147483647",
    "2147483648",
    "4294967296",
    "99999999999999999999"
  )

  private val key: Gen[String] = Gen.frequency(3 -> CanonicalGens.text, 2 -> Gen.oneOf(nearIndexes), 2 -> Gen.choose(0, 12).map(_.toString))

  private def data(depth: Int): Gen[CanonicalValue] =
    if (depth <= 0) CanonicalGens.scalar
    else
      Gen.frequency(
        1 -> CanonicalGens.scalar,
        2 -> Gen.choose(0, 12).flatMap(Gen.listOfN(_, data(depth - 1))).map(vs => CanonicalValue.array(vs.toVector).fixture),
        2 -> Gen.choose(0, 6).flatMap(Gen.listOfN(_, Gen.zip(key, data(depth - 1)))).map(kvs => CanonicalValue.map(kvs.toMap).fixture)
      )

  /** A segment that usually reaches into `v`, and otherwise just misses it. */
  private def segmentInto(v: CanonicalValue): Gen[String] = v match {
    case CArray(vs)            => Gen.frequency(4 -> Gen.choose(0, vs.size + 1).map(_.toString), 1 -> key)
    case CMap(m) if m.nonEmpty => Gen.frequency(4 -> Gen.oneOf(m.keys), 1 -> key)
    case _                     => key
  }

  private def pathInto(v: CanonicalValue, length: Int): Gen[List[String]] =
    if (length <= 0) Gen.const(Nil)
    else segmentInto(v).flatMap(s => pathInto(reference(v, List(s)), length - 1).map(s :: _))

  private val walks: Gen[(CanonicalValue, List[String])] =
    for {
      v    <- data(3)
      n    <- Gen.choose(0, 5)
      path <- pathInto(v, n)
    } yield (v, path)

  test("the walk reads what the reference reads, for every segment form") {
    forall(walks) {
      case (v, path) => expect.same(reference(v, path), Values.at(v, path.toVector))
    }
  }

  private given Show[CText | CInt] = Show.fromToString

  /** A computed segment as first converted: text as it is, a 64-bit integer as its decimal form. */
  private def rendered(s: CText | CInt): String = s match {
    case CText(t) => t
    case CInt(i)  => i.toLong.toString
  }

  private val wideIndexes: List[Long] = List(-1L, 1000000000L, Int.MaxValue.toLong, Int.MaxValue + 1L, Long.MaxValue, Long.MinValue)

  /** A computed segment naming what `s` names, as text, as an integer where `s` is a decimal, or a wide integer. */
  private def computed(s: String): Gen[CText | CInt] = {
    val text: Gen[CText | CInt] = Gen.const(CanonicalValue.text(s).fixture)
    s.toLongOption.fold(text)(n =>
      Gen.frequency(
        1 -> text,
        3 -> Gen.const(CanonicalGens.int(BigInt(n))),
        1 -> Gen.oneOf(wideIndexes).map(w => CanonicalGens.int(BigInt(w)))
      )
    )
  }

  test("a computed path's own segments read what their decimal forms read") {
    val gen = for {
      (v, path) <- walks
      segments  <- Gen.sequence[List[CText | CInt], CText | CInt](path.map(computed))
    } yield (v, segments.toVector)
    forall(gen) {
      case (v, segments) =>
        expect.same(reference(v, segments.map(rendered).toList), Values.at(v, segments))
    }
  }

  pureTest("an array segment is a decimal index of at most nine digits, without leading zeros") {
    val xs = CanonicalValue.array(Vector.tabulate(12)(i => CanonicalGens.int(BigInt(i)))).fixture
    val read = (seg: String) => Values.at(xs, Vector(seg))
    expect
      .same(CanonicalGens.int(0), read("0"))
      .and(expect.same(CanonicalGens.int(7), read("7")))
      .and(expect.same(CanonicalGens.int(11), read("11")))
      .and(expect.same(CNull, read("12")))
      .and(nearIndexes.map(s => expect.same((s, CNull), (s, read(s)))).reduce(_ and _))
  }

  pureTest("a walk starts at its segment `from`, and a path with no segments left is the value itself") {
    val v = CanonicalValue.map(Map("a" -> CanonicalValue.array(Vector(True, False)).fixture)).fixture
    expect
      .same(False, Values.at(v, Vector("a", "1"), 0))
      .and(expect.same(False, Values.at(CanonicalValue.array(Vector(True, False)).fixture, Vector("a", "1"), 1)))
      .and(expect.same(v, Values.at(v, Vector("a"), 1)))
      .and(expect.same(CNull, Values.at(True, Vector("a"))))
  }

  private def outcome(json: String, data: String)(using jlvm: Jlvm): Outcome =
    jlvm.evaluate(Parser.parse(json).fixture, JsonSurface.parse(data).fixture, Map.empty, Config(schedule = GasSchedule.V3.copy(io = None)))

  private def result(json: String, data: String)(using Jlvm): Either[JlvmError, CanonicalValue] = outcome(json, data).result

  test("a computed path inside a callback reads, and notes an ambiguous read, as the written path does") { jlvm =>
    given Jlvm = jlvm
    val data = """{"0": "data", "a": {"0": "data a"}, "xs": [{"0": "element", "a": {"0": "element a"}}, ["element 1"]]}"""
    def both(written: String, computed: String, expected: String, warned: Vector[String], over: String = """{"var": "xs"}""") =
      List(s"""{"var": "$written"}""", s"""{"var": [$computed]}""").map { read =>
        val o = outcome(s"""{"map": [$over, $read]}""", data)
        expect
          .same((read, Right(JsonSurface.parse(expected).fixture)), (read, o.result))
          .and(expect.same((read, warned.map(p => Warning.AmbiguousPath(Preview.of(p)))), (read, o.warnings)))
      }.reduce(_ and _)
    IO(
      both("0", "[0]", """["element", "data"]""", Vector("0"))
        .and(both("a.0", """["a", 0]""", """["element a", "data a"]""", Vector("a.0")))
        .and(both("a.0", """["a", "0"]""", """["element a", "data a"]""", Vector("a.0")))
        .and(both("", "[]", "[7]", Vector.empty, over = "[7]"))
        .and(
          expect.same(
            Vector(Warning.AmbiguousPath(Preview.of("a.0"))),
            outcome("""{"map": [{"var": "xs"}, {"var": [["a", 0]]}]}""", """{"a": 1, "xs": [{"a": [5]}, {"a": [6]}]}""").warnings
          )
        )
    )
  }

  test("an integer segment indexes an array exactly where its decimal form would, at most nine digits") {
    val boundaries = List(-1L, 0L, 1L, 999999999L, 1000000000L, Int.MaxValue.toLong, Int.MaxValue + 1L, Long.MaxValue, Long.MinValue)
    val gen = Gen.oneOf(Gen.oneOf(boundaries), Gen.long, Gen.choose(-2L, 2000000000L))
    forall(gen) { n =>
      expect.same((n, Decimal.matches(n.toString)), (n, Values.indexable(BigInt(n))))
    }
  }

  private val segmentKind =
    JlvmError.Type(
      Site.Var,
      JlvmError.TypeReason.Expected(Vector(ValueKind.Text, ValueKind.Int), ValueKind.Bool, JlvmError.Role.Segment)
    )
  private val segmentWidth = JlvmError.Domain(Site.Var, JlvmError.DomainReason.PathSegmentWidth)

  test("a computed path is refused at its first segment that is not one, whether or not the walk reaches it") { jlvm =>
    given Jlvm = jlvm
    val wide = "18446744073709551616"
    val data = """{"a": [10, 20, 30]}"""
    IO(
      expect
        .same(Right(CanonicalGens.int(30)), result("""{"var": [["a", 2]]}""", data))
        .and(expect.same(Right(CanonicalGens.int(30)), result("""{"var": [["a", "2"]]}""", data)))
        .and(expect.same(Right(CanonicalGens.int(30)), result("""{"var": [["a", 2], 0]}""", data)))
        .and(expect.same(Left(segmentKind), result(s"""{"var": [["a", true, $wide]]}""", data)))
        .and(expect.same(Left(segmentWidth), result(s"""{"var": [["a", $wide, true]]}""", data)))
        .and(expect.same(Left(segmentKind), result(s"""{"var": [["missing", 0, true]]}""", data)))
        .and(expect.same(Left(segmentWidth), result(s"""{"var": [["missing", $wide]]}""", data)))
    )
  }
}
