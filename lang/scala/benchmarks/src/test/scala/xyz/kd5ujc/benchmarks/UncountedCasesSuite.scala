package xyz.kd5ujc.benchmarks

import cats.effect.IO
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.jlvm.JlvmError.LimitReason
import xyz.kd5ujc.jlvm.{Jlvm, JlvmError, Parser}
import xyz.kd5ujc.numerics.Ratio

import weaver.SimpleIOSuite

import GasCases.Work
import GasRatios.{Shown, Task}

object UncountedCasesSuite extends SimpleIOSuite {

  private def get[E <: FixtureFailure.Cause, A](e: Either[E, A]): A = FixtureFailure.get(e)
  private def array(vs:                            Vector[CanonicalValue]): CanonicalValue = get(CanonicalValue.array(vs))
  private def integer(n:                           BigInt): CanonicalValue = get(CanonicalValue.int(n))

  private def field(data: CanonicalValue, key: String): Option[CanonicalValue] = data match {
    case CMap(entries) => entries.get(key)
    case _             => None
  }

  /** What a case's program evaluates to, from its data alone, computed without the JLVM: `None` where the data lacks it. */
  private type Value = CanonicalValue => Option[CanonicalValue]

  private def fill(n: Int, v: CanonicalValue): Value = _ => Some(array(Vector.fill(n)(v)))
  private val one: Value = _ => Some(CInt(1))

  /** The data's `key`, as a baseline that reads it gives it. */
  private def read(key: String): Value = field(_, key)

  /** The data's `key`, `n` times: a `map` body that reads it. */
  private def readEach(n: Int, key: String): Value = data => field(data, key).map(v => array(Vector.fill(n)(v)))

  /** The last element of the data's `key`: a `reduce` body that reads it. */
  private def last(key: String): Value = data => field(data, key).collect { case CArray(vs) => vs.lastOption }.flatten

  /** `[m, k]` for the last `k` of the data's `key`: a `reduce` body that reads both. */
  private def lastWithMap(key: String): Value = data => (field(data, "m"), last(key)(data)).mapN((m, k) => array(Vector(m, k)))

  /** The data's `a0`, `a1`, ... in an array: an operation's reads, as its baseline gives them. */
  private def reads(n: Int): Value = data => (0 until n).toVector.traverse(i => field(data, s"a$i")).map(array)

  /**
   * 1024 ones, the chains' ends, where the data's paths `[c, i, ...]` visit chain `i` exactly `times` times for each `i`
   * below `chains`, and no other.
   */
  private def visits(chains: Int, times: Int): Value = data =>
    field(data, "p").collect {
      case CArray(ps) => ps.collect { case CArray(_ +: CInt(i) +: _) => i.toInt }.groupMapReduce(identity)(_ => 1)(_ + _)
    }.filter(_ == (0 until chains).map(_ -> times).toMap)
      .flatMap(_ => fill(1024, CInt(1))(data))

  /**
   * The last key of `keys` (texts, or paths `[m, key]`) looked up in the data's map `m`, or whether it holds it, as a
   * `reduce` keeps it: only where the map holds every key, so no lookup misses, and the keys are exactly `distinct`
   * different ones, so they vary as the case says.
   */
  private def looked(keys: String, has: Boolean, distinct: Int): Value = data =>
    (field(data, "m"), field(data, keys)).tupled.flatMap {
      case (CMap(m), CArray(ks)) if ks.distinct.size == distinct =>
        ks.traverse {
          case CText(k)                             => m.get(k)
          case CArray(Vector(CText("m"), CText(k))) => m.get(k)
          case _                                    => None
        }.flatMap(_.lastOption)
          .map(v => if (has) True else v)
      case _ => None
    }

  /** `floor` of `n/d`, `d` positive. */
  private def floor(n: BigInt, d: BigInt): BigInt = {
    val (q, r) = n /% d
    if (r.signum < 0) q - 1 else q
  }

  /** The rounding rows' numerator: the unstructured 4096-bit word of seed 21, made odd and prime to 5. */
  private val numerator: BigInt = {
    val odd = GasCases.word(4096, 21).setBit(0)
    if (odd % 5 == 0) odd + 2 else odd
  }

  /** The rounding rows' denominators: each power of 5 and its width in bits. */
  private val fives: List[(Int, Int)] = List((441, 1024), (882, 2048), (1763, 4094))

  /** A rounding of the data's rational `a0`, which must be exactly `n/d`: none of any other operand. */
  private def rounded(n: BigInt, d: BigInt, f: (BigInt, BigInt) => BigInt): Value = data =>
    field(data, "a0").collect { case CRational(r) if r.numerator == n && r.denominator == d => integer(f(n, d)) }

  /**
   * Each rounding operation's group, its charges on a rational of a 4096-bit numerator over 1024, 2048 and 4094 bits
   * ([[fives]]' order), and its value.
   */
  private val roundings: List[(String, List[Long], (BigInt, BigInt) => BigInt)] = List(
    ("floor", List(716L, 844L, 1092L), floor),
    ("ceil", List(716L, 844L, 1092L), (n, d) => -floor(-n, d)),
    // half to even
    (
      "round",
      List(716L, 844L, 1092L),
      (n, d) => {
        val q = floor(n, d)
        (2 * (n - q * d)).compare(d) match {
          case c if c < 0 => q
          case c if c > 0 => q + 1
          case _          => if (q.testBit(0)) q + 1 else q
        }
      }
    ),
    // half away from zero
    ("round_half_up", List(796L, 924L, 1172L), (n, d) => floor(2 * n.abs + d, 2 * d) * n.signum)
  )

  /** `a0 × (1/a1)` for integers, or `a0 × a1` for an integer and a rational, from the data. */
  private val product: Value = data =>
    (field(data, "a0"), field(data, "a1")).tupled.flatMap {
      case (CInt(p), CInt(q))      => Some(get(Ratio.of(p, q)))
      case (CInt(p), CRational(r)) => Some(get(Ratio.of(p * r.numerator, r.denominator)))
      case _                       => None
    }.map(r => get(CanonicalValue.number(r)))

  /** The map a map expression of `n` keys sharing a `prefix`-character prefix builds: each to 1. */
  private def mapOf(n: Int, prefix: Int): Value = _ =>
    Some(get(CanonicalValue.map(Vector.tabulate(n)(i => GasCases.prefixed(prefix, i) -> CInt(1)))))

  private def text(s: String): Value = _ => Some(get(CanonicalValue.text(s)))

  /**
   * Each case's name, group, adjustment and charge, as `check` prints them (and `gas_ratios.rs` alike, every outcome
   * `ok`), its program's value and its baseline's.
   */
  private val expected: List[(String, String, Long, Long, Value, Value)] = {
    val paths = List(
      ("var: a static 241-segment path down a chain of 240 nested arrays, 1024 times", 983040L, fill(1024, CInt(1)), readEach(1024, "c")),
      (
        "var: a static 241-segment path down a chain of 240 nested one-key maps, 1024 times",
        983040L,
        fill(1024, CInt(1)),
        readEach(1024, "c")
      ),
      (
        "var: a computed 241-segment path of integer indexes down a chain of 240 nested arrays, 1024 times",
        1062912L,
        fill(1024, CInt(1)),
        readEach(1024, "p")
      ),
      (
        "var: a computed 241-segment path of text indexes down a chain of 240 nested arrays, 1024 times",
        1062912L,
        fill(1024, CInt(1)),
        readEach(1024, "p")
      ),
      (
        "var: a computed 241-segment path of text keys down a chain of 240 nested one-key maps, 1024 times",
        1062912L,
        fill(1024, CInt(1)),
        readEach(1024, "p")
      ),
      ("var: a computed 241-segment path whose first key is absent, 1024 times", 1062912L, fill(1024, CNull), readEach(1024, "p")),
      ("var: a computed 10,000-segment path whose first key is absent, 64 times", 2564736L, fill(64, CNull), readEach(64, "p")),
      ("var: 1024 computed 242-segment paths into 8 chains of 240 nested arrays", 1067008L, visits(8, 128), read("p")),
      ("var: 1024 computed 242-segment paths into 1024 chains of 240 nested arrays", 1067008L, visits(1024, 1), read("p")),
      ("var: 1024 computed 242-segment paths into 1024 chains of 240 nested one-key maps", 1067008L, visits(1024, 1), read("p")),
      (
        "var: a static 65-segment path down 64 nested maps of 1024 keys, by the last key of each, 1024 times",
        262144L,
        one,
        read("c")
      ),
      (
        "var: a static 17-segment path down 16 nested maps of 16384 keys, by the last key of each, 1024 times",
        65536L,
        one,
        read("c")
      )
    ).map((n, charge, v, b) => (n, "perPathSegment", 0L, charge, v, b))
    // each map's size, the charge of 65,536 `get`s or `has`s in it (a search pays by the map's levels), and how many
    // different keys the 65,536 drawn are
    val lookups = List((65536, 6160384L, 41432), (1 << 20, 6946816L, 63573)).flatMap { (n, searched, distinct) =>
      List(
        (
          s"get: 65,536 lookups of varying keys in $n keys, 1-character prefix",
          "get",
          2097152L,
          searched,
          looked("ks", has = false, distinct),
          lastWithMap("ks")
        ),
        (
          s"has: 65,536 lookups of varying keys in $n keys, 1-character prefix",
          "has",
          2097152L,
          searched,
          looked("ks", has = true, distinct),
          lastWithMap("ks")
        ),
        (
          s"var: 65,536 computed paths [m, key] of varying keys in $n keys, 1-character prefix",
          "var",
          0L,
          5373952L,
          looked("ps", has = false, distinct),
          last("ps")
        )
      )
    } :+ (
      "get: 65,536 lookups of one key in 1048576 keys, 1-character prefix",
      "get",
      2097152L,
      6946816L,
      // the last key's own value, 2^20 - 1
      (data: CanonicalValue) => looked("ks", has = false, 1)(data).filter(_ == CInt(1048575)),
      lastWithMap("ks")
    )
    val mapExpressions = List(
      ("2 keys of 7 characters, in reverse order, 4096 times", 172032L, mapOf(2, 1)),
      ("64 keys of 7 characters, in a shuffled order, 4096 times", 5505024L, mapOf(64, 1)),
      ("1024 keys of 7 characters, in a shuffled order, 256 times", 5505024L, mapOf(1024, 1)),
      ("1024 keys of 7 characters, in order, 256 times", 5505024L, mapOf(1024, 1)),
      ("64 keys sharing a 250-character prefix, in a shuffled order, 1024 times", 1376256L, mapOf(64, 250)),
      ("16 keys sharing a 2500-character prefix, in a shuffled order, 1024 times", 344064L, mapOf(16, 2500)),
      ("60 keys sharing a 4096-character prefix, in a shuffled order, 256 times", 322560L, mapOf(60, 4096)),
      ("60 keys sharing a 4096-character prefix, in order, 256 times", 322560L, mapOf(60, 4096)),
      ("7 keys sharing a 32768-character prefix, in reverse order, 256 times", 37632L, mapOf(7, 32768)),
      ("2 keys sharing a 131000-character prefix, in reverse order, 256 times", 10752L, mapOf(2, 131000))
    ).map((n, charge, v) => (s"map expression: $n", "element", 0L, charge, v, one))
    val rounding = roundings.flatMap { (o, charges, f) =>
      fives.zip(charges).flatMap {
        case ((k, bits), charge) =>
          List("+" -> numerator, "-" -> -numerator).map((sign, n) =>
            (s"$o: ${sign}4096-bit numerator over 5^$k ($bits bits)", o, 21L, charge, rounded(n, BigInt(5).pow(k), f), reads(1))
          )
      }
    }
    // the consecutive pairs' baseline reads `a0` and evaluates `1/a1`
    val reciprocal: Value = data =>
      (field(data, "a0"), field(data, "a1")).tupled.collect {
        case (p, CInt(q)) => array(Vector(p, get(CanonicalValue.number(get(Ratio.of(BigInt(1), q))))))
      }
    val products = List(
      ("*: a 1024-bit Jacobsthal integer by 1 over the Jacobsthal below it", 4163L, reciprocal),
      ("*: a 2048-bit Jacobsthal integer by 1 over the Jacobsthal below it", 11427L, reciprocal),
      ("*: a 4095-bit Jacobsthal integer by 1 over the Jacobsthal below it", 36697L, reciprocal),
      ("*: a 1024-bit Fibonacci integer by 1 over the Fibonacci below it", 4163L, reciprocal),
      ("*: a 2048-bit Fibonacci integer by 1 over the Fibonacci below it", 11427L, reciprocal),
      ("*: a 4095-bit Fibonacci integer by 1 over the Fibonacci below it", 36697L, reciprocal),
      ("*: a 4095-bit integer by 1/5^1763", 36697L, reads(2))
    ).map((n, charge, b) => (n, "*", 32L, charge, product, b))
    val trims = List(
      ("64,000 spaces", "", 64076L),
      ("64,000 tabs", "", 64076L),
      ("32,000 no-break spaces (U+00A0)", "", 64076L),
      ("21,333 ideographic spaces (U+3000)", "", 64075L),
      ("32,000 spaces, x, 32,000 spaces", "x", 64077L)
    ).map((n, trimmed, charge) => (s"trim: $n", "trim", 21L, charge, text(trimmed), reads(1)))
    // 15 reads more than the baseline's, each `varAccess + perPathSegment` and an array element, 1024 times
    val bindings = List(
      "var: 16 reads of the outermost binding of 1 nested let, against 1, in a map body, 1024 times",
      "var: 16 reads of the outermost binding of 125 nested lets, against 1, in a map body, 1024 times"
    ).map(n =>
      (n, "varAccess", 0L, 15L * (70 + 4 + 11) * 1024, fill(1024, array(Vector.fill(16)(CInt(7)))), fill(1024, array(Vector(CInt(7)))))
    )
    paths ++ lookups ++ mapExpressions ++ rounding ++ products ++ trims ++ bindings
  }

  pureTest("the rounding rows' operands: one 4096-bit numerator, prime to 10, over 5^441, 5^882 and 5^1763") {
    expect
      .same(4096, numerator.bitLength)
      .and(expect.same((true, true), (numerator.testBit(0), numerator.mod(5) != 0)))
      .and(expect.same(fives.map(_._2), fives.map((k, _) => BigInt(5).pow(k).bitLength)))
  }

  /** A case as `check` shows it, with its baseline's outcome. */
  final private case class Row(name: String, group: String, adjust: Long, charge: Long, shown: Shown, baseline: Shown) {
    def shownAs: (String, String, Long, Long, Shown, Shown) = (name, group, adjust, charge, shown, baseline)
  }

  test("each case: exactly these, in order, each charged exactly, its program's value and its baseline's exact") {
    Jlvm.load[IO].flatMap { jlvm =>
      // one case at a time, so that one case's data alone is held: the lookups' maps hold 2^20 keys. Each value is held
      // to its expectation here, as whether it is exact, so a failure names the case without printing its value
      UncountedCases.all
        .zip(expected)
        .traverse { (c, e) =>
          IO.fromEither(GasRatios.prepare(jlvm)(c).leftMap(GasRatios.Failure(_))).flatMap { p =>
            (p.program, p.baseline) match {
              case (Task.Evaluation(program, data), Task.Evaluation(baseline, _)) =>
                val value = jlvm.evaluate(program, data, Map.empty, GasRatios.unlimited).result
                val baseValue = jlvm.evaluate(baseline, data, Map.empty, GasRatios.unlimited).result
                val base = Shown.of(baseValue)
                val exact = (e._5(data).exists(v => value == Right(v)), e._6(data).exists(v => baseValue == Right(v)))
                GasRatios
                  .checked(jlvm, p)
                  .map(shown => p.charged(jlvm).map(charge => (Row(c.name, c.group, c.adjust, charge, shown, base), exact)))
              case _ => IO.pure(Left(GasRatios.Error.RecipeWork(c.name, c.work)))
            }
          }
        }
        .map { rows =>
          val got = rows.sequence
          expect
            .same(67, UncountedCases.all.size)
            .and(expect.same(List.fill(67)(Work.Evaluate), UncountedCases.all.map(_.work)))
            .and(
              expect.same(
                Right(expected.map((n, g, a, charge, _, _) => (n, g, a, charge, Shown.Ok, Shown.Ok))),
                got.map(_.map(_._1.shownAs))
              )
            )
            .and(expect.same(Right(expected.map(_._1 -> (true, true))), got.map(_.map((row, exact) => row.name -> exact))))
        }
    }
  }

  pureTest("125 lets nest around the binding cases' body, the deepest the depth bound admits: 126 are refused") {
    List(16, 1).foldLeft(success) { (all, reads) =>
      val body = UncountedCases.bindingBody(reads)
      all
        .and(expect.same(Right(()), Parser.parse(UncountedCases.lets(UncountedCases.DeepestLets, body).noSpaces).void))
        .and(
          expect.same(
            Left(JlvmError.Limit(LimitReason.CanonicalDepth(256))),
            Parser.parse(UncountedCases.lets(UncountedCases.DeepestLets + 1, body).noSpaces).void
          )
        )
    }
  }
}
