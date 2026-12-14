package xyz.kd5ujc.core.canonical

import java.nio.charset.StandardCharsets.UTF_8

import cats.Eval
import cats.data.State
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalError._
import xyz.kd5ujc.core.canonical.CanonicalJson.{RenderError, TextSink}
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.numerics.Ratio
import xyz.kd5ujc.test.{fixture, fixtureAt}

import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

/**
 * The JSON renderer's cost, counted rather than timed: a sink that keeps only how many characters it was given, and in
 * how many appends, shows that every character of a rendering is written once, whatever the value's depth or width.
 */
object JsonRenderSuite extends SimpleIOSuite with Checkers {

  private def get[A](e: Either[Any, A]): A = e.fixture

  /** What reached the sink, as counts alone: characters, appends, and the longest append. */
  final private case class Count(chars: Long, appends: Long, longest: Int)

  private given TextSink[Count] = (c, _, from, until) => Count(c.chars + (until - from), c.appends + 1, c.longest.max(until - from))

  private def counted(v: CanonicalValue, maxBytes: Long = CanonicalJson.MaxRenderBytes): Either[RenderError, Count] =
    CanonicalJson.renderInto(v, maxBytes, Count(0L, 0L, 0))

  /** Code-point order as the order of the keys' UTF-8 bytes, read as unsigned: independent of the renderer's. */
  private val Utf8Order: Ordering[String] = (a, b) => java.util.Arrays.compareUnsigned(a.getBytes(UTF_8), b.getBytes(UTF_8))

  /**
   * The renderer before it was one pass: each level built its children's strings and joined them, so a character was
   * copied once per level above it. Kept as the oracle for what the rendering is.
   */
  private def byLevels(value: CanonicalValue): Either[CanonicalError, String] = {
    def quote(s: String): String =
      s.flatMap {
        case '"'          => "\\\""
        case '\\'         => "\\\\"
        case '\n'         => "\\n"
        case '\r'         => "\\r"
        case '\t'         => "\\t"
        case '\b'         => "\\b"
        case '\f'         => "\\f"
        case c if c < ' ' => f"\\u${c.toInt}%04x"
        case c            => c.toString
      }.prepended('"').appended('"')
    def go(v: CanonicalValue): Eval[Either[CanonicalError, String]] =
      v match {
        case CNull        => Eval.now("null".asRight)
        case CBool(b)     => Eval.now(b.toString.asRight)
        case i: CInt      => Eval.now(CanonicalJson.integerText(i).asRight)
        case r: CRational => Eval.now(CanonicalJson.rationalText(r))
        case t: CText     => Eval.now(quote(t.value).asRight)
        case CBytes(_)    => Eval.now(NotJsonRepresentable(NotJson.Bytes).asLeft)
        case CArray(vs)   => Eval.defer(vs.traverse(go)).map(_.sequence.map(_.mkString("[", ",", "]")))
        case CMap(m) =>
          Eval
            .defer(m.toVector.sortBy(_._1)(using Utf8Order).traverse {
              case (k, x) => go(x).map(_.map(quote(k) + ":" + _))
            })
            .map(_.sequence.map(_.mkString("{", ",", "}")))
      }
    go(value).value
  }

  private val chain: CanonicalValue =
    (1 to CanonicalValue.MaxDepth).foldLeft(CInt(7): CanonicalValue)((v, _) => get(CanonicalValue.array(Vector(v))))

  private val mapChain: CanonicalValue =
    (1 to CanonicalValue.MaxDepth).foldLeft(get(CanonicalValue.text("a\"b\n\u0001é😀")): CanonicalValue) { (v, i) =>
      get(CanonicalValue.map(List(s"k$i" -> v, "z" -> CInt(i.toLong))))
    }

  private val wide: CanonicalValue =
    get(
      CanonicalValue.map(
        (0 until 20000).map(i => f"key$i%05d" -> (if (i % 2 == 0) CInt(i.toLong) else get(CanonicalValue.text(s"v\t$i")))).toList
      )
    )

  test("the one-pass renderer writes what rendering level by level wrote, refusals included") {
    forall(CanonicalGens.value(4)) { v =>
      expect.same(byLevels(v).leftMap(RenderError.Canonical(_)), CanonicalJson.render(v))
    }
  }

  pureTest("every character of a depth-256 chain, a deep map chain and a wide map is appended once") {
    // the longest append is a scalar, a run of a text or key, or an escape: never a container's text
    List(("array chain", chain, 1), ("map chain", mapChain, "\\u0001".length), ("wide map", wide, "key00000".length)).foldMap {
      case (name, v, longest) =>
        val text = get(CanonicalJson.render(v))
        counted(v) match {
          case Right(Count(chars, appends, longestAppend)) =>
            // rendering level by level copied each character once per level above it: about 66,000 for the chain
            expect(chars == text.length.toLong, s"$name: $chars characters appended for a rendering of ${text.length}")
              .and(expect(appends <= 4L * v.weight, s"$name: $appends appends for a value of weight ${v.weight}"))
              .and(expect(longestAppend == longest, s"$name: the longest append is $longestAppend characters"))
              .and(expect.same(byLevels(v), Right(text)))
          case Left(e) => Left(e).fixtureAt(name)
        }
    }
  }

  pureTest("the ceiling leaves the builder room to double and then inflate to two bytes a unit") {
    // a builder of capacity 2n + 2 units, inflated past Latin-1, holds 4n + 4 bytes: within the JVM's largest array
    val largestArray = Int.MaxValue.toLong - 8
    expect(4 * CanonicalJson.MaxRenderBytes + 4 <= largestArray, s"${4 * CanonicalJson.MaxRenderBytes + 4} bytes")
  }

  pureTest("the chain's rendering is its 513 characters, written in 513 appends") {
    expect
      .same(Right(Count(513L, 513L, 1)), counted(chain))
      .and(expect.same(Right("[" * 256 + "7" + "]" * 256), CanonicalJson.render(chain)))
  }

  pureTest("a limit counts UTF-8 bytes: a rendering of exactly the limit is written, one byte over it is TooLarge") {
    val samples =
      List(chain, mapChain, wide, get(CanonicalValue.text("é😀\u0000")), get(CanonicalValue.array(Vector(CNull, True, CInt(-5)))))
    samples.foldMap { v =>
      val text = get(CanonicalJson.render(v))
      val bytes = text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length.toLong
      expect
        .same(Right(text), CanonicalJson.renderWithin(v, bytes))
        .and(expect.same(Left(RenderError.TooLarge((bytes - 1).toInt)), CanonicalJson.renderWithin(v, bytes - 1)))
    }
  }

  pureTest("a value heavier than the limit is refused before anything is written, however heavy it is") {
    // [$, $] applied 70 times: a weight that saturates at 2^63 - 1, built in 70 steps
    val dag = get(BuiltValues.build(BuiltValues.of(CInt(1)).wrap(BuiltValues.Pair, 70)))
    expect
      .same(Weight.Max, dag.weight)
      .and(expect.same(Left(RenderError.TooLarge(1000)), counted(dag, 1000L)))
      .and(expect.same(Left(RenderError.TooLarge(1000)), CanonicalJson.renderWithin(dag, 1000L)))
      .and(
        expect.same(
          Left(RenderError.TooLarge(CanonicalJson.MaxRenderBytes)),
          CanonicalJson.render(dag)
        )
      )
      .and(expect.same(Left(RenderError.TooLarge(10)), counted(wide, 10L)))
      .and(expect.same(Left(RenderError.TooLarge(0)), CanonicalJson.renderWithin(CNull, -1L)))
      .and(expect.same(Right("null"), CanonicalJson.renderWithin(CNull, Long.MaxValue)))
  }

  pureTest("what JSON cannot represent is refused at the first such part, unless the limit is met first") {
    val withBytes = get(CanonicalValue.array(Vector(get(CanonicalValue.text("x" * 50)), CBytes(scodec.bits.ByteVector(1)))))
    expect
      .same(Left(RenderError.Canonical(NotJsonRepresentable(NotJson.Bytes))), CanonicalJson.renderWithin(withBytes, 1000L))
      .and(expect.same(Left(RenderError.TooLarge(20)), CanonicalJson.renderWithin(withBytes, 20L)))
  }

  pureTest("a rational's decimal is found without writing it, as writing it finds, at the digit and scale bounds") {
    // every numerator within two of d 10^(10000 - s) and of the powers of two either side of it, of either sign, and
    // 1 and 3, over denominators of every kind: the cases of the Rust SDK's own test of `has_decimal`
    val (two, five, ten) = (BigInt(2), BigInt(5), BigInt(10))
    val denominators = List(
      two,
      five,
      ten,
      BigInt(3),
      BigInt(7) * two.pow(10),
      two.pow(4000),
      five.pow(4000),
      two.pow(3) * five.pow(9997),
      two.pow(9999) * 5,
      two.pow(10000),
      five.pow(10000),
      two.pow(10001)
    )
    val outcomes = for {
      d <- denominators
      scale = get(Ratio.of(BigInt(1), d)).decimalScale.getOrElse(0)
      atBound = d * ten.pow(math.max(0, 10000 - scale))
      centres = List(atBound, BigInt(1) << atBound.bitLength, BigInt(1) << (atBound.bitLength - 1))
      n <- (centres.flatMap(c => (-2 to 2).map(c + _)) ++ List(BigInt(1), BigInt(3))).flatMap(n => List(-n, n))
      r <- CanonicalValue.number(get(Ratio.of(n, d))).toOption.collect { case r: CRational => r }
    } yield (CanonicalJson.rationalWithin(r), CanonicalJson.rationalText(r).void)
    val mismatched = outcomes.filter { case (checked, written) => checked != written }
    val counts = outcomes.groupMapReduce(_._2)(_ => 1)(_ + _)
    val expected: Map[Either[CanonicalError, Unit], Int] = Map(
      Right(())                                                  -> 170,
      Left(NotJsonRepresentable(NotJson.OverLongNumber))         -> 102,
      Left(NotJsonRepresentable(NotJson.NonTerminatingRational)) -> 6
    )
    expect.same(Nil, mismatched).and(expect.same(expected, counts))
  }

  /**
   * The seeded cases the Scala, Rust and TypeScript cores draw alike (splitmix64 from `0x6a6c766d`), so that each one's
   * check is held to its own renderer on the same rationals, and the outcomes pinned below are the same three times
   * over. A case is a denominator `2^twos 5^fives`, one time in twenty times 3, 7, 9, 11, 13 or `2^61 - 1`, over a
   * numerator near the digit bound for it (`d 10^(10000 - max(twos, fives))`), near a power of two there, or of any
   * width.
   */
  private object DecimalCases {
    final case class Case(numerator: BigInt, denominator: BigInt)

    private val next: State[Long, Long] = State { previous =>
      val state = previous + 0x9e3779b97f4a7c15L
      val mixed = (state ^ (state >>> 30)) * 0xbf58476d1ce4e5b9L
      val again = (mixed ^ (mixed >>> 27)) * 0x94d049bb133111ebL
      (state, again ^ (again >>> 31))
    }

    private def below(bound: Long): State[Long, Long] = next.map(java.lang.Long.remainderUnsigned(_, bound))

    private val WordMask = (BigInt(1) << 64) - 1

    /** A number exactly `width` bits wide: `ceil(width / 64)` draws, most significant first, cut to `width` bits, its top bit set. */
    private def bits(width: Long): State[Long, BigInt] =
      next.replicateA(((width + 63) / 64).toInt).map { words =>
        val drawn = words.foldLeft(BigInt(0))((acc, w) => (acc << 64) | (BigInt(w) & WordMask))
        (drawn & ((BigInt(1) << width.toInt) - 1)) | (BigInt(1) << (width.toInt - 1))
      }

    private def pick(small: Long, near: Long, wide: Long): State[Long, Long] =
      below(3).flatMap {
        case 0 => below(small)
        case 1 => below(21).map(near + _)
        case _ => below(wide)
      }

    private val exponents: State[Long, (Long, Long)] = below(10).flatMap { kind =>
      if (kind < 4) (pick(41, 9990, 14001), pick(41, 9990, 14307)).tupled
      else if (kind < 7)
        for {
          which <- below(3)
          scale <- which match {
            case 0 => below(10000).map(_ + 1)
            case 1 => below(6).map(_ + 9995)
            case _ => below(30).map(_ + 1)
          }
          side  <- below(2)
          other <- below(scale + 1)
        } yield if (side == 0) (scale, other) else (other, scale)
      else (below(3001), below(3001)).tupled
    }

    /** `(twos, fives, d)`, drawn again until `d` is past 1 and within the width bound. */
    private def denominator: State[Long, (Long, Long, BigInt)] =
      for {
        exps <- exponents
        extra <- below(20).flatMap(e =>
          if (e == 0) below(6).map(i => Vector(3L, 7L, 9L, 11L, 13L, (1L << 61) - 1)(i.toInt)) else State.pure(1L)
        )
        d = (BigInt(1) << exps._1.toInt) * BigInt(5).pow(exps._2.toInt) * extra
        found <-
          if (d > 1 && d.bitLength <= CanonicalValue.MaxRationalBits) State.pure[Long, (Long, Long, BigInt)]((exps._1, exps._2, d))
          else denominator
      } yield found

    val draw: State[Long, Case] =
      for {
        over <- denominator
        (twos, fives, d) = over
        bound = d * BigInt(10).pow(math.max(0, 10000 - math.max(twos, fives).toInt))
        mode <- below(20)
        n <-
          if (mode < 8) below(101).map(r => bound + r - 50)
          else if (mode < 14) below(9).flatMap(r => bits(math.max(1L, bound.bitLength + r - 4)))
          else if (mode < 17) (below(7), below(7)).mapN((r, o) => (BigInt(1) << math.max(0L, bound.bitLength + r - 3).toInt) + o - 3)
          else below(CanonicalValue.MaxRationalBits.toLong).flatMap(r => bits(r + 1))
        sign <- below(2)
      } yield Case(if (sign == 0) -n else n, d)
  }

  pureTest("a rational's decimal is found without writing it, as writing it finds, on the seeded cases every core draws alike") {
    // each case, in order, folds into an FNV-1a digest: its sign, the low 64 bits of its numerator's magnitude and of its
    // denominator (little-endian), and its outcome's tag (written 0, over-long 1, non-terminating 2, skipped 3). The Rust
    // and TypeScript cores pin the same counts, digest and final generator state, so the three draw the same cases and
    // reach the same outcomes. The pins were computed independently from canonical-encoding.md's rule: the reduced n/d is
    // written when its scale s is at most 10000 and |n| 10^s < d 10^10000.
    val (state, cases) = DecimalCases.draw.replicateA(320).run(0x6a6c766dL).value
    val outcomes = cases.map { c =>
      // a numerator of 0 or past the width bound, or a case that reduces to an integer, is skipped
      val rational =
        if (c.numerator == 0 || c.numerator.abs.bitLength > CanonicalValue.MaxRationalBits) None
        else
          CanonicalValue.number(get(Ratio.of(c.numerator, c.denominator))).fixture match {
            case r: CRational => Some(r)
            case _            => None
          }
      rational.fold((3, Option.empty[(Either[CanonicalError, Unit], Either[CanonicalError, Unit])])) { r =>
        val written = CanonicalJson.rationalText(r).void
        val tag = written match {
          case Right(())                                                  => 0
          case Left(NotJsonRepresentable(NotJson.OverLongNumber))         => 1
          case Left(NotJsonRepresentable(NotJson.NonTerminatingRational)) => 2
          case Left(other)                                                => Left(other).fixtureAt("a rational's own refusal")
        }
        (tag, Option.when(CanonicalJson.rationalWithin(r) != written)((CanonicalJson.rationalWithin(r), written)))
      }
    }
    val tags = outcomes.map(_._1)
    def low(x: BigInt): List[Long] = List.tabulate(8)(i => (x.toLong >>> (8 * i)) & 0xff)
    val digest = cases.zip(tags).foldLeft(0xcbf29ce484222325L) {
      case (h, (c, t)) =>
        ((if (c.numerator < 0) 1L else 0L) :: low(c.numerator.abs) ::: low(c.denominator) ::: List(t.toLong))
          .foldLeft(h)((h, b) => (h ^ b) * 0x100000001b3L)
    }
    expect
      .same(Nil, outcomes.flatMap(_._2))
      .and(expect.same(List(185, 111, 15, 9), List(0, 1, 2, 3).map(t => tags.count(_ == t))))
      .and(expect.same(0xfedf2b59e4c168faL, digest))
      .and(expect.same(0x7c9732a444cd8830L, state))
  }
}
