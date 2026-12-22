package xyz.kd5ujc.jlvm

import cats.Show
import cats.effect.{IO, Resource}

import scala.annotation.tailrec
import scala.collection.immutable.SortedMap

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

  // ---- resolution and the computed read, against their first definitions

  /** [[Scope.resolve]] as first written: every frame's binding listed, then the innermost one read. */
  private def resolvedBefore[S](data: CanonicalValue, frames: List[Frame], path: Vector[S])(using segment: PathSegment[S]): Resolved =
    path.headOption match {
      case Some(first) if frames.nonEmpty =>
        val key = segment.key(first)
        frames.flatMap(_.lookup(key).toList) match {
          case inner :: outer => Resolved(Values.at(inner, path, 1), outer.nonEmpty || Values.step(data, first) != CNull)
          case Nil            => Resolved(Values.at(data, path), ambiguous = false)
        }
      case Some(_) => Resolved(Values.at(data, path), ambiguous = false)
      case None    => Resolved(frames.headOption.fold(data)(_.element), ambiguous = false)
    }

  private given Show[Frame] = Show.fromToString

  private def keysOf(v: CanonicalValue): List[String] = v match {
    case CMap(m) => m.keys.toList
    case _       => Nil
  }

  private val frame: Gen[Frame] =
    Gen.frequency(3 -> data(2).map(Frame.Element(_)), 1 -> Gen.zip(data(2), data(2)).map { case (c, a) => Frame.Accumulating(c, a) })

  /** A scope over `data` inside `frames`, innermost first. */
  private def scoped(data: CanonicalValue, frames: List[Frame]): Scope =
    frames.reverse.foldLeft(Scope(data, SortedMap.empty[String, CanonicalValue]))(_.enter(_))

  /**
   * Data, frames (none to three, innermost first) and a path whose first key a frame or the data usually binds, going
   * on into what it binds: so reads resolve in an inner frame, an outer one, the data, more than one of them, or none.
   */
  private val resolutions: Gen[(CanonicalValue, List[Frame], List[String])] =
    for {
      d      <- data(3)
      frames <- Gen.choose(0, 3).flatMap(Gen.listOfN(_, frame))
      names = ("current" :: "accumulator" :: keysOf(d) ++ frames.flatMap(f => keysOf(f.element))).distinct
      first <- Gen.frequency(4 -> Gen.oneOf(names), 1 -> key)
      start = frames.flatMap(_.lookup(first).toList).headOption.getOrElse(Values.step(d, first))
      rest  <- Gen.choose(0, 4).flatMap(pathInto(start, _))
      empty <- Gen.frequency(1 -> true, 9 -> false)
    } yield (d, frames, if (empty) Nil else first :: rest)

  test("a written or computed path resolves in the frames and the data as the first definition resolved it") {
    val gen = for {
      (d, frames, path) <- resolutions
      segments          <- Gen.sequence[List[CText | CInt], CText | CInt](path.map(computed))
    } yield (d, frames, path.toVector, segments.toVector)
    forall(gen) {
      case (d, frames, path, segments) =>
        expect
          .same(resolvedBefore(d, frames, path), scoped(d, frames).resolve(path))
          .and(expect.same(resolvedBefore(d, frames, segments), scoped(d, frames).resolve(segments)))
    }
  }

  /** A computed path's segments as first converted: every value read, then the first that is not a segment refused. */
  private def convertedBefore(ss: Vector[CanonicalValue]): Either[JlvmError, Vector[CText | CInt]] = {
    val (refusals, path) = ss.partitionMap[JlvmError, CText | CInt] {
      case t: CText                     => Right(t)
      case i @ CInt(n) if n.isValidLong => Right(i)
      case CInt(_)                      => Left(segmentWidth)
      case other =>
        Left(
          JlvmError.Type(
            Site.Var,
            JlvmError.TypeReason.Expected(Vector(ValueKind.Text, ValueKind.Int), ValueKind.of(other), JlvmError.Role.Segment)
          )
        )
    }
    refusals.headOption.toLeft(path)
  }

  /** Values that are not segments, of every other kind and of integers past 64 bits, at both ends. */
  private val notSegments: List[CanonicalValue] = List(
    True,
    CNull,
    CanonicalGens.int(BigInt(Long.MaxValue) + 1),
    CanonicalGens.int(BigInt(Long.MinValue) - 1),
    CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(BigInt(1), BigInt(2)).fixture).fixture,
    CanonicalValue.text("0x01").flatMap(t => CanonicalValue.array(Vector(t))).fixture,
    CanonicalValue.map(Map("a" -> True)).fixture,
    CBytes(scodec.bits.ByteVector(1, 2))
  )

  /** A computed path: segments into `v` (text or integer), with now and then a value that is not one, anywhere. */
  private def computedInto(v: CanonicalValue): Gen[Vector[CanonicalValue]] =
    for {
      n        <- Gen.choose(0, 5)
      path     <- pathInto(v, n)
      segments <- Gen.sequence[List[CText | CInt], CText | CInt](path.map(computed))
      spoiled  <- Gen.frequency(3 -> Gen.const(None), 1 -> Gen.zip(Gen.choose(0, n), Gen.oneOf(notSegments)).map(Some(_)))
    } yield {
      val values = segments.toVector.map(s => s: CanonicalValue)
      spoiled.fold(values) { case (at, bad) => values.patch(at, Vector(bad), if (at < n) 1 else 0) }
    }

  private def config = Config(schedule = GasSchedule.V3.copy(io = None))

  private def array(vs: Vector[CanonicalValue]): CanonicalValue = CanonicalValue.array(vs).fixture

  /** `v`'s entries without the keys `names`, as a map: an empty one if `v` is no map. */
  private def without(v: CanonicalValue, names: Set[String]): CanonicalValue =
    CanonicalValue
      .map(v match {
        case CMap(m) => m.toVector.filterNot { case (k, _) => names(k) }
        case _       => Vector.empty
      })
      .fixture

  /** An element binding no `ys`. */
  private val element: Gen[CanonicalValue] = data(2).map {
    case x @ CMap(_) => without(x, Set("ys"))
    case x           => x
  }

  test("a computed path's read inside no, one or two callbacks is its first definition's: value, refusal and warning") { jlvm =>
    val gen = for {
      d <- data(3).map(without(_, Set("xs", "ys")))
      // the elements bind no `ys`, so the inner callback's collection is always the data's
      xs     <- Gen.choose(0, 3).flatMap(Gen.listOfN(_, element)).map(_.toVector)
      ys     <- Gen.choose(0, 2).flatMap(Gen.listOfN(_, data(2))).map(_.toVector)
      target <- Gen.oneOf(Vector(d) ++ xs ++ ys)
      path   <- computedInto(target)
      dflt   <- Gen.option(Gen.const[CanonicalValue](CanonicalGens.int(7)))
    } yield (d, xs, ys, path, dflt)
    forall(gen) {
      case (d, xs, ys, ss, dflt) =>
        val body = dflt.fold("""{"var": {"var": "$path"}}""")(_ => """{"var": [{"var": "$path"}, 7]}""")
        val whole = CanonicalValue.map(keysOf(d).map(k => k -> Values.step(d, k)) ++ List("xs" -> array(xs), "ys" -> array(ys))).fixture
        def run(program: String) = jlvm.evaluate(Parser.parse(program).fixture, whole, Map("path" -> array(ss)), config)
        def value(frames: List[Frame], p: Vector[CText | CInt]): CanonicalValue =
          resolvedBefore(whole, frames, p).value match {
            case CNull => dflt.getOrElse(CNull)
            case v     => v
          }
        // one distinct warning at most: every read is of the same path
        def warned(scopes: List[List[Frame]], p: Vector[CText | CInt]): Vector[Warning] =
          Vector(Warning.AmbiguousPath(Preview.of(PathSegment.render(p)))).filter(_ => scopes.exists(resolvedBefore(whole, _, p).ambiguous))
        val converted = convertedBefore(ss)
        val (top, inMap, inMaps) =
          (run(body), run(s"""{"map": [{"var": "xs"}, $body]}"""), run(s"""{"map": [{"var": "xs"}, {"map": [{"var": "ys"}, $body]}]}"""))
        val pairs = for {
          x <- xs.toList
          y <- ys.toList
        } yield List(Frame.Element(y), Frame.Element(x))
        // a refusal is met only where a body runs
        val (mapResult, mapWarnings) = converted.fold(
          e => (if (xs.isEmpty) Right(array(Vector.empty)) else Left(e), Vector.empty[Warning]),
          p => (Right(array(xs.map(x => value(List(Frame.Element(x)), p)))), warned(xs.toList.map(x => List(Frame.Element(x))), p))
        )
        val (mapsResult, mapsWarnings) = converted.fold(
          e => (if (pairs.isEmpty) Right(array(xs.map(_ => array(Vector.empty)))) else Left(e), Vector.empty[Warning]),
          p => (Right(array(xs.map(x => array(ys.map(y => value(List(Frame.Element(y), Frame.Element(x)), p)))))), warned(pairs, p))
        )
        expect
          .same(converted.map(value(Nil, _)), top.result)
          .and(expect.same(Vector.empty[Warning], top.warnings))
          .and(expect.same(mapResult, inMap.result))
          .and(expect.same(mapWarnings, inMap.warnings))
          .and(expect.same(mapsResult, inMaps.result))
          .and(expect.same(mapsWarnings, inMaps.warnings))
    }
  }

  private def text(s: String): CanonicalValue = CanonicalValue.text(s).fixture

  test("a computed path walks a chain as deep as data holds, to its end, or is refused after the walk ends") { jlvm =>
    val depth = 240
    val arrays = (1 to depth).foldLeft[CanonicalValue](CInt(1))((x, _) => array(Vector(x)))
    val maps = (1 to depth).foldLeft[CanonicalValue](CInt(1))((x, _) => CanonicalValue.map(Vector("k" -> x)).fixture)
    val d = CanonicalValue.map(Vector("a" -> arrays, "m" -> maps)).fixture
    def path(first: String, rest: Vector[CanonicalValue]): CanonicalValue = array(text(first) +: rest)
    def read(p: CanonicalValue, body: String = """{"var": {"var": "$path"}}""", over: CanonicalValue = d) =
      jlvm.evaluate(Parser.parse(body).fixture, over, Map("path" -> p), config)
    val zeros = Vector.fill[CanonicalValue](depth)(CInt(0))
    val ks = Vector.fill(depth)(text("k"))
    val wide = CanonicalGens.int(BigInt(Long.MaxValue) + 1)
    // inside a callback whose element holds `a` too, a chain ending in 2: the walk starts in the frame, at the second
    // segment, and reads the frame's chain, not the data's
    val inFrame = """{"map": [{"var": "xs"}, {"var": {"var": "$path"}}]}"""
    val twos = (1 to depth).foldLeft[CanonicalValue](CInt(2))((x, _) => array(Vector(x)))
    val framed = CanonicalValue.map(Vector("a" -> arrays, "xs" -> array(Vector(CanonicalValue.map(Vector("a" -> twos)).fixture)))).fixture
    val framedRead = read(path("a", zeros), inFrame, framed)
    IO(
      expect
        .same(Right(CInt(1)), read(path("a", zeros)).result)
        .and(expect.same(Right(CInt(1)), read(path("a", Vector.fill(depth)(text("0")))).result))
        .and(expect.same(Right(CInt(1)), read(path("m", ks)).result))
        // a step past the end reads null, which a default stands in for
        .and(expect.same(Right(CNull), read(path("m", ks :+ text("k"))).result))
        .and(expect.same(Right(CanonicalGens.int(7)), read(path("a", zeros :+ CInt(0)), """{"var": [{"var": "$path"}, 7]}""").result))
        // refused at the last segment, after a walk to it, or after a miss at the first step
        .and(expect.same(Left(segmentKind), read(path("a", zeros.init :+ True)).result))
        .and(expect.same(Left(segmentWidth), read(path("m", ks.init :+ wide)).result))
        .and(expect.same(Left(segmentKind), read(path("a", CInt(5) +: zeros.tail.init :+ True)).result))
        .and(expect.same(Right(CNull), read(path("a", CInt(5) +: zeros.tail)).result))
        .and(expect.same(Right(array(Vector(CInt(2)))), framedRead.result))
        .and(expect.same(Vector(Warning.AmbiguousPath(Preview.of(("a" +: Vector.fill(depth)("0")).mkString(".")))), framedRead.warnings))
        .and(expect.same(Left(segmentKind), read(path("a", zeros.init :+ True), inFrame, framed).result))
        .and(expect.same(Vector.empty[Warning], read(path("a", zeros.init :+ True), inFrame, framed).warnings))
    )
  }

  test("an empty computed path reads the data outside callbacks and the element inside one, null being the default") { jlvm =>
    val d = CanonicalValue.map(Vector("xs" -> array(Vector(CInt(1), CNull, text("x"))))).fixture
    def read(body: String) = jlvm.evaluate(Parser.parse(body).fixture, d, Map("path" -> array(Vector.empty)), config)
    IO(
      expect
        .same(Right(d), read("""{"var": {"var": "$path"}}""").result)
        .and(
          expect
            .same(Right(array(Vector(CInt(1), CNull, text("x")))), read("""{"map": [{"var": "xs"}, {"var": {"var": "$path"}}]}""").result)
        )
        .and(
          expect.same(
            Right(array(Vector(CInt(1), CanonicalGens.int(7), text("x")))),
            read("""{"map": [{"var": "xs"}, {"var": [{"var": "$path"}, 7]}]}""").result
          )
        )
        .and(expect.same(Vector.empty[Warning], read("""{"map": [{"var": "xs"}, {"var": {"var": "$path"}}]}""").warnings))
    )
  }
}
