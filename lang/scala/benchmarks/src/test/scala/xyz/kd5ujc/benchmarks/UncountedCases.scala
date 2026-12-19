package xyz.kd5ujc.benchmarks

import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.jlvm.{GasSchedule, Op}
import xyz.kd5ujc.numerics.Ratio

import io.circe.Json
import io.circe.syntax._

import GasCases.{GasCase, op, pair, prefixed, prefixedMap, word}

/**
 * Shapes whose work grows along a dimension their charge does not count, or which reach a cost no other case reaches:
 * the rows GitHub issues #291 to #295 ask for, so that a hosted campaign can tell whether a rate must change. Each is an
 * evaluation, charged as [[GasCases]]' are, in the group of the rate it tests:
 *   - data paths (`perPathSegment`): static and computed paths down chains of nested arrays and one-key maps, read hot
 *     (one path, many times) and cold (a different path into a different chain each time); a computed path whose first
 *     key is absent, which converts every segment and walks nothing; and static paths whose every segment searches a
 *     large map, where `get` would pay its search;
 *   - map lookups with varying keys (`get`, `has`, and `var` of a computed path `[m, key]`) in maps of 2^16 and 2^20
 *     keys, beside one key looked up again and again;
 *   - map expressions (`element`): short keys, many keys and keys sharing a long prefix, written in order and shuffled;
 *   - rounding (`floor`, `ceil`, `round`, `round_half_up`) of a rational whose 4096-bit numerator is divided by a
 *     denominator of 1024, 2048 or 4094 bits, of either sign;
 *   - `*` of a wide integer and a rational: consecutive Jacobsthal numbers ([[IoCases.jacobsthal]]), the binary gcd's
 *     worst case, and consecutive Fibonacci numbers ([[IoCases.fibonacci]]), Euclid's, so whichever gcd a node runs
 *     meets its own; and an unstructured integer by `1/5^1763`;
 *   - `trim` of long white-space runs;
 *   - a `$name` read of the outermost of the deepest nesting of `let`s a program can hold, and of a single `let`.
 */
object UncountedCases {

  private val schedule = GasSchedule.V3
  private def get[E <: FixtureFailure.Cause, A](e: Either[E, A]): A = FixtureFailure.get(e)
  private def t(s:                                 String): CanonicalValue = get(CanonicalValue.text(s))
  private def a(vs:                                Vector[CanonicalValue]): CanonicalValue = get(CanonicalValue.array(vs))
  private def m(kvs:                               (String, CanonicalValue)*): CanonicalValue = get(CanonicalValue.map(kvs.toVector))
  private def int(n:                               BigInt): CanonicalValue = get(CanonicalValue.int(n))
  private def rat(n:                               BigInt, d: BigInt): CanonicalValue = get(CanonicalValue.number(get(Ratio.of(n, d))))

  private def v(path: String): Json = Json.obj("var" -> path.asJson)

  /** `{"map": [{"var": over}, body]}`: `body` evaluated once per element of the data's `over`. */
  private def each(over: String, body: Json): String = Json.obj("map" -> Json.arr(v(over), body)).noSpaces

  /**
   * `{"reduce": [{"var": over}, body, null]}`: `body` evaluated once per element of the data's `over`, keeping only the
   * last value, where a `map` of values that hold a large map would pass the weight bound.
   */
  private def reduced(over: String, body: Json): String = Json.obj("reduce" -> Json.arr(v(over), body, Json.Null)).noSpaces

  /** An array expression's charge, `literal + element × n`: what a baseline that reads `n` arguments pays for them. */
  private def array(n: Int): Long = schedule.literal.value + schedule.element.value * n

  /** The next state of a xorshift64 generator. */
  private def xorshift(s: Long): Long = {
    val x = s ^ (s << 13)
    val y = x ^ (x >>> 7)
    y ^ (y << 17)
  }

  /** `count` indices below `bound`, drawn with repetition from a xorshift64 generator started at `seed`. */
  private[benchmarks] def draws(count: Int, bound: Int, seed: Long): Vector[Int] =
    LazyList.iterate(xorshift(seed))(xorshift).take(count).map(s => java.lang.Long.remainderUnsigned(s, bound.toLong).toInt).toVector

  /** An odd number not divisible by 5, so a rational over a power of 5 or 2 keeps it whole. */
  private def coprimeTo10(n: BigInt): BigInt = {
    val odd = n.setBit(0)
    if (odd % 5 == 0) odd + 2 else odd
  }

  // ---------------------------------------------------------------- data paths

  /** The depth of the chains a path walks, one segment for each level and one for the data's key `c`. */
  private[benchmarks] val Depth = 240

  /** How often a hot path is read in one evaluation. */
  private[benchmarks] val Reads = 1024

  /** A chain a path walks: `depth` levels around `1`, each level an array of one element or a map of one key, `k`. */
  private enum Chain(val what: String, val key: String) {
    case Arrays extends Chain("arrays", "0")
    case OneKeyMaps extends Chain("one-key maps", "k")

    def value(depth: Int): CanonicalValue = (1 to depth).foldLeft[CanonicalValue](CInt(1)) { (x, _) =>
      this match {
        case Arrays     => a(Vector(x))
        case OneKeyMaps => m(key -> x)
      }
    }

    /** The key, as a computed path's segment: an index is an integer, a map's key text. */
    def segment: CanonicalValue = this match {
      case Arrays     => CInt(0)
      case OneKeyMaps => t(key)
    }
  }

  private def zeros(n: Int): CanonicalValue = a(Vector.fill(n)(CInt(0)))

  /** A computed path: the key `first`, then `rest` segment by segment. */
  private def segments(first: String, rest: Vector[CanonicalValue]): CanonicalValue = a(t(first) +: rest)

  /**
   * One path read [[Reads]] times in a `map` body, against the body that reads only what the path starts from (the data's
   * `c`, or the computed path itself): so the case times the walk past the first segment (static), or the conversion
   * and the walk (computed), each over data the evaluation has just read.
   */
  private val hotPaths: List[GasCase] = {
    val (arrays, maps) = (Chain.Arrays.value(Depth), Chain.OneKeyMaps.value(Depth))
    val segmentsTo = s"${Depth + 1}-segment path"
    def static(chain: Chain) =
      pair(
        s"var: a static $segmentsTo down a chain of $Depth nested ${chain.what}, $Reads times",
        "perPathSegment",
        each("n", v(("c" +: Vector.fill(Depth)(chain.key)).mkString("."))),
        each("n", v("c")),
        m("c" -> chain.value(Depth), "n" -> zeros(Reads))
      )
    def computed(what: String, data: CanonicalValue, reads: Int = Reads) =
      pair(
        s"var: a computed $what, $reads times",
        "perPathSegment",
        each("n", Json.obj("var" -> v("p"))),
        each("n", v("p")),
        data
      )
    List(
      static(Chain.Arrays),
      static(Chain.OneKeyMaps),
      computed(
        s"$segmentsTo of integer indexes down a chain of $Depth nested arrays",
        m("c" -> arrays, "p" -> segments("c", Vector.fill(Depth)(CInt(0))), "n" -> zeros(Reads))
      ),
      computed(
        s"$segmentsTo of text indexes down a chain of $Depth nested arrays",
        m("c" -> arrays, "p" -> segments("c", Vector.fill(Depth)(t("0"))), "n" -> zeros(Reads))
      ),
      computed(
        s"$segmentsTo of text keys down a chain of $Depth nested one-key maps",
        m("c" -> maps, "p" -> segments("c", Vector.fill(Depth)(t("k"))), "n" -> zeros(Reads))
      ),
      // the data has no key `x`: the read converts every segment and walks nothing
      computed(s"$segmentsTo whose first key is absent", m("p" -> segments("x", Vector.fill(Depth)(CInt(0))), "n" -> zeros(Reads))),
      computed("10,000-segment path whose first key is absent", m("p" -> segments("x", Vector.fill(9999)(CInt(0))), "n" -> zeros(64)), 64)
    )
  }

  /**
   * [[Reads]] different computed paths, each `[c, i, 0, ...]` or `[c, i, k, ...]` into chain `i` of the data's `c`, each
   * read once, against the body that reads only the path: the paths, and the chains when there are many, are not in
   * cache. Eight chains are visited in a random order, 128 times each; 1024 chains each once, in a random order.
   */
  private val coldPaths: List[GasCase] =
    List((Chain.Arrays, 8), (Chain.Arrays, Reads), (Chain.OneKeyMaps, Reads)).map {
      case (chain, chains) =>
        val order = EqualityCases.shuffled(Reads, 0x9e3779b97f4a7c15L).map(_ % chains)
        pair(
          s"var: $Reads computed ${Depth + 2}-segment paths into $chains chains of $Depth nested ${chain.what}",
          "perPathSegment",
          each("p", Json.obj("var" -> v(""))),
          each("p", v("")),
          m(
            "c" -> a(Vector.fill(chains)(chain.value(Depth))),
            "p" -> a(order.map(i => segments("c", CInt(i.toLong) +: Vector.fill(Depth)(chain.segment))))
          )
        )
    }

  /**
   * `levels` maps of `keys` keys nested by their last key (`k` and a 6-digit index), each other key holding an integer:
   * a path down them searches a map of `keys` keys at every segment after the first, which pays `perPathSegment`
   * alone, where `get` pays its search by the map's levels.
   */
  private def searchedChain(levels: Int, keys: Int): CanonicalValue =
    (1 to levels).foldLeft[CanonicalValue](CInt(1)) { (inner, _) =>
      get(CanonicalValue.map(Vector.tabulate(keys)(i => prefixed(1, i) -> (if (i == keys - 1) inner else CInt(i.toLong)))))
    }

  /** One such path read [[Reads]] times as a `reduce` body, against the body that reads the data's `c`. */
  private val searchedPaths: List[GasCase] =
    List((64, 1024), (16, 16384)).map {
      case (levels, keys) =>
        pair(
          s"var: a static ${levels + 1}-segment path down $levels nested maps of $keys keys, by the last key of each, $Reads times",
          "perPathSegment",
          reduced("n", v(("c" +: Vector.fill(levels)(prefixed(1, keys - 1))).mkString("."))),
          reduced("n", v("c")),
          m("c" -> searchedChain(levels, keys), "n" -> zeros(Reads))
        )
    }

  // ---------------------------------------------------------------- map lookups with varying keys

  /** Lookups in one evaluation, each of a key drawn at random from the map's. */
  private[benchmarks] val Lookups = 1 << 16

  /**
   * [[Lookups]] lookups, in a map of `n` keys (`k` and a 6-digit index, as [[GasCases]]' maps), of keys drawn at random:
   * each search misses cache down the map, which one key looked up again and again does not. Each lookup is a `reduce`
   * body: `get` and `has` against the same reads in an array; `var` of the computed path `[m, key]` against reading the
   * path.
   */
  private def varying(n: Int): List[GasCase] = {
    val keys = draws(Lookups, n, 0x2545f4914f6cdd1dL + n).map(prefixed(1, _))
    val mp = prefixedMap(n, 1)
    def searched(o: Op, which: String, ks: Vector[String]) =
      pair(
        s"${o.wire}: 65,536 lookups of $which in $n keys, 1-character prefix",
        o.wire,
        reduced("ks", Json.obj(o.wire -> Json.arr(v("m"), v("")))),
        reduced("ks", Json.arr(v("m"), v(""))),
        m("m" -> mp, "ks" -> a(ks.map(t))),
        array(2) * Lookups
      )
    List(
      searched(Op.Get, "varying keys", keys),
      searched(Op.Has, "varying keys", keys),
      pair(
        s"var: 65,536 computed paths [m, key] of varying keys in $n keys, 1-character prefix",
        "var",
        reduced("ps", Json.obj("var" -> v(""))),
        reduced("ps", v("")),
        m("m" -> mp, "ps" -> a(keys.map(k => a(Vector(t("m"), t(k))))))
      )
    ) ++ Option.when(n == (1 << 20))(searched(Op.Get, "one key", Vector.fill(Lookups)(prefixed(1, n - 1)))).toList
  }

  private val lookups: List[GasCase] = varying(1 << 16) ++ varying(1 << 20)

  // ---------------------------------------------------------------- map expressions

  /**
   * A map expression of the given keys, each to `1`, written in that order in the program, evaluated `runs` times as a
   * `reduce` body, against the body `1` (the shape the audit read, L-2). Its charge is `literal + element × n` and its
   * values' whatever its keys: the keys' length is what no charge counts. Both backends sort a map expression's fields
   * when they parse it, so a program's key order reaches no evaluation: the rows in order are controls for that.
   */
  private def mapExpression(name: String, keys: Vector[String], runs: Int): GasCase =
    pair(
      s"map expression: $name, $runs times",
      "element",
      Json.obj("reduce" -> Json.arr(v("a0"), Json.fromFields(keys.map(_ -> 1.asJson)), Json.Null)).noSpaces,
      Json.obj("reduce" -> Json.arr(v("a0"), 1.asJson, Json.Null)).noSpaces,
      m("a0" -> zeros(runs))
    )

  private val mapExpressions: List[GasCase] = {
    def keys(n:     Int, prefix: Int): Vector[String] = Vector.tabulate(n)(prefixed(prefix, _))
    def shuffled(n: Int, prefix: Int): Vector[String] = EqualityCases.shuffled(n, 0x2545f4914f6cdd1dL + n).map(prefixed(prefix, _))
    List(
      mapExpression("2 keys of 7 characters, in reverse order", keys(2, 1).reverse, 4096),
      mapExpression("64 keys of 7 characters, in a shuffled order", shuffled(64, 1), 4096),
      mapExpression("1024 keys of 7 characters, in a shuffled order", shuffled(1024, 1), 256),
      mapExpression("1024 keys of 7 characters, in order", keys(1024, 1), 256),
      mapExpression("64 keys sharing a 250-character prefix, in a shuffled order", shuffled(64, 250), 1024),
      mapExpression("16 keys sharing a 2500-character prefix, in a shuffled order", shuffled(16, 2500), 1024),
      mapExpression("60 keys sharing a 4096-character prefix, in a shuffled order", shuffled(60, 4096), 256),
      mapExpression("60 keys sharing a 4096-character prefix, in order", keys(60, 4096), 256),
      mapExpression("7 keys sharing a 32768-character prefix, in reverse order", keys(7, 32768).reverse, 256),
      mapExpression("2 keys sharing a 131000-character prefix, in reverse order", keys(2, 131000).reverse, 256)
    )
  }

  // ---------------------------------------------------------------- arithmetic and text

  /** The powers of 5 the rounding rows divide by: 1024, 2048 and 4094 bits, each within the 4096-bit bound on a part. */
  private val Fives: List[Int] = List(441, 882, 1763)

  /**
   * Each rounding of `±n/5^k`, `n` an unstructured 4096-bit number, over each power of [[Fives]]: quotients of about
   * 3072, 2048 and 2 bits. A division's time grows with the quotient's width and the denominator's, against a charge
   * linear in the operand's weight; with the numerator fixed, the three widths tell one from the other. The rational
   * is the data's, so the baseline only reads it.
   */
  private val rounding: List[GasCase] = {
    val n = coprimeTo10(word(4096, 21))
    for {
      o            <- List(Op.Floor, Op.Ceil, Op.Round, Op.RoundHalfUp)
      k            <- Fives
      fives         = BigInt(5).pow(k)
      (sign, part) <- List("+" -> n, "-" -> -n)
    } yield op(s"${sign}4096-bit numerator over 5^$k (${fives.bitLength} bits)", o, rat(part, fives))
  }

  /**
   * `*` of an integer and the reciprocal of another: `a0 × (1/a1)` for consecutive Jacobsthal numbers, whose gcd takes
   * the binary gcd's most steps (`BigInteger.gcd` runs it on operands this close in length), and for consecutive
   * Fibonacci numbers, Euclid's worst case (all quotients 1), which a Lehmer gcd meets; each against the same reads.
   * Then an unstructured 4095-bit integer by `1/5^1763`. An integer operand adds nothing to the charge's
   * `RationalLimbs2` term.
   */
  private val products: List[GasCase] = {
    val args = Json.arr(v("a0"), Json.obj("/" -> Json.arr(1.asJson, v("a1"))))
    for {
      (kind, consecutive) <- List[(String, Int => (BigInt, BigInt))]("Jacobsthal" -> IoCases.jacobsthal, "Fibonacci" -> IoCases.fibonacci)
      bits                <- List(1024, 2048, 4095)
    } yield {
      val (p, q) = consecutive(bits)
      pair(
        s"*: a $bits-bit $kind integer by 1 over the $kind below it",
        "*",
        Json.obj("*" -> args).noSpaces,
        args.noSpaces,
        m("a0" -> int(p), "a1" -> int(q)),
        array(2)
      )
    }
  } :+ op("a 4095-bit integer by 1/5^1763", Op.Mul, int(coprimeTo10(word(4095, 11))), rat(BigInt(1), BigInt(5).pow(1763)))

  /** `trim` removing long runs of white space, of one and of several UTF-8 bytes. */
  private val whiteSpace: List[GasCase] =
    List(
      "64,000 spaces"                      -> " " * 64000,
      "64,000 tabs"                        -> "\t" * 64000,
      "32,000 no-break spaces (U+00A0)"    -> "\u00a0" * 32000,
      "21,333 ideographic spaces (U+3000)" -> "\u3000" * 21333,
      "32,000 spaces, x, 32,000 spaces"    -> (" " * 32000 + "x" + " " * 32000)
    ).map((name, s) => op(name, Op.Trim, t(s)))

  // ---------------------------------------------------------------- bindings

  /**
   * The most `let`s that nest around [[bindingBody]]: the program's canonical form then reaches the depth bound (256
   * levels, docs/specs/jlvm.md §3), each `let` taking two.
   */
  private[benchmarks] val DeepestLets = 125

  /**
   * `{"let": [[["x0", 7]], {"let": [[["x1", 1]], ... body]}]}`: `k` nested `let`s, `x0` the outermost, the only one
   * bound to 7, so a read of any inner binding gives another value.
   */
  private[benchmarks] def lets(k: Int, body: Json): Json =
    (k - 1 to 0 by -1).foldLeft(body) { (b, i) =>
      Json.obj("let" -> Json.arr(Json.arr(Json.arr(s"x$i".asJson, (if (i == 0) 7 else 1).asJson)), b))
    }

  /** `reads` reads of `$x0` in an array, the body of a `map` over the data's `n`. */
  private[benchmarks] def bindingBody(reads: Int): Json =
    Json.obj("map" -> Json.arr(v("n"), Json.fromValues(Vector.fill(reads)(v("$x0")))))

  /**
   * 16 reads of the outermost binding at every run of a callback body inside `k` nested `let`s, against 1: a binding
   * is resolved by walking the enclosing scopes on Rust, one level a `let`, and charged `varAccess + perPathSegment` at
   * any depth.
   */
  private val bindings: List[GasCase] =
    List(1, DeepestLets).map { k =>
      pair(
        s"var: 16 reads of the outermost binding of $k nested let${if (k == 1) "" else "s"}, against 1, in a map body, $Reads times",
        "varAccess",
        lets(k, bindingBody(16)).noSpaces,
        lets(k, bindingBody(1)).noSpaces,
        m("n" -> zeros(Reads))
      )
    }

  def all: List[GasCase] =
    hotPaths ++ coldPaths ++ searchedPaths ++ lookups ++ mapExpressions ++ rounding ++ products ++ whiteSpace ++ bindings
}
