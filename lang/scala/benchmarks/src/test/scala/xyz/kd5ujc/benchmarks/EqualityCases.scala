package xyz.kd5ujc.benchmarks

import scala.annotation.tailrec

import xyz.kd5ujc.accumulators.ValueCommitment
import xyz.kd5ujc.accumulators.merkle.{MerkleCodec, MerkleTree}
import xyz.kd5ujc.accumulators.trie.{KeyMode, Trie, TrieHashing, TrieProofs}
import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.canonical.CanonicalValue.CBytes
import xyz.kd5ujc.core.hash.{Hasher, Sha256}
import xyz.kd5ujc.jlvm.{GasSchedule, JsonSurface, Op}

import io.circe.Json
import io.circe.syntax._
import scodec.bits.ByteVector

import GasCases.GasCase

/**
 * Structural equality (`==`, `!=`, `===`), array membership (`in`) and deduplication (`unique`, `intersect`) on nested
 * values: the shapes behind their per-`Weight` rates (docs/specs/jlvm.md §7). Values a program builds share their parts
 * (DAGs whose expanded weight, which the charges count, is far beyond their memory); values decoded from the data share
 * nothing, so every node is walked; near-copies differ only in their last leaf, so every element is walked in full; and
 * trees built a level at a time lie in memory in the order a walk visits them or out of it. Each case is plain text, as
 * both harnesses read it. A baseline evaluates the same bindings and the same argument reads, so a case times the
 * operation alone, and `adjust` is what the operation's arguments cost as the baseline's array expression (`literal +
 * element × n`). Where that array would be too deep a value or too heavy a result to return (a broom's arguments are
 * 256 levels deep, and 64 pairs of depth-17 trees weigh past the result-weight bound), the baseline returns each of the
 * operation's `n` arguments negated instead ([[negated]]: `[!x, !y]` for two, `[![x, y]]` for `unique`'s one), and
 * `adjust` adds the `n` `!`s ([[negatedCost]]): every baseline evaluates to a value, which both harnesses require. The
 * level-built cases all take that form, at depths whose arguments would not need it too, so they share one shape.
 * The proof operations that commit a value (`merkle_verify`, `trie_verify`, `trie_prefix_verify`, `trie_range_verify`)
 * are here too, each committing one level-built tree under proofs of it that verify ([[commitments]]): the walk that
 * hashing a claim takes.
 */
object EqualityCases {

  private val schedule = GasSchedule.V3

  /** An array expression of `n` reads, which a baseline evaluates in place of an operation over `n` arguments. */
  private def array(n: Int): Long = schedule.literal.value + schedule.element.value * n

  /**
   * [[negated]]'s cost besides its `n` arguments: a light value in place of an operation over them, which evaluates the
   * same argument expressions.
   */
  private def negatedCost(n: Int): Long = array(n) + n * schedule.cost(Op.Not).base.value

  // ---------------------------------------------------------------- programs, in the JSON surface

  private def v(path:    String): Json = Json.obj("var" -> path.asJson)
  private def call(op:   String, args: Json*): Json = Json.obj(op -> Json.fromValues(args))
  private def numbers(n: Int): Json = Json.obj("literal" -> Json.fromValues((0 until n).map(Json.fromInt)))
  private def ints(ns:   Int*): Json = Json.fromValues(ns.map(Json.fromInt))

  private def let(bindings: List[(String, Json)], body: Json): Json =
    Json.obj("let" -> Json.arr(Json.fromValues(bindings.map((name, e) => Json.arr(name.asJson, e))), body))

  /** `[acc, ...]` (`wide` of them) `d` times over `init`: each level holds the one below `wide` times, shared. */
  private def doubled(d: Int, init: Json, wide: Int = 2): Json =
    call("reduce", numbers(d), Json.fromValues(Vector.fill(wide)(v("$accumulator"))), init)

  /** `{a: acc, b: acc}` (the keys given) `d` times over `init`. */
  private def doubledMap(d: Int, init: Json, keys: (String, String) = ("a", "b")): Json =
    call("reduce", numbers(d), Json.obj(keys._1 -> v("$accumulator"), keys._2 -> v("$accumulator")), init)

  /**
   * `{"d": D(d), "p": P(d)}`: D doubled over `same`, and P(d) = [D(d - 1), P(d - 1)] over `differing`, so P(d) is D(d)
   * but its last leaf, and shares every other part with it.
   */
  private def near(d: Int, same: Json, differing: Json): Json = {
    val step =
      Json.obj("d" -> Json.arr(v("$accumulator.d"), v("$accumulator.d")), "p" -> Json.arr(v("$accumulator.d"), v("$accumulator.p")))
    call("reduce", numbers(d), step, Json.obj("d" -> same, "p" -> differing))
  }

  private val one = ints(1)

  /** `[!a, !b, ...]`: each argument evaluated, as `{op: [a, b, ...]}` evaluates it, into a boolean. */
  private def negated(args: Json*): Json = Json.fromValues(args.map(call("!", _)))

  // ---------------------------------------------------------------- data, as JSON text

  /** A binary tree of depth `d` over `leaf`: decoded, every node is its own. */
  private[benchmarks] def tree(d: Int, leaf: String = "1"): String =
    if (d == 0) leaf
    else {
      val t = tree(d - 1, leaf)
      s"[$t,$t]"
    }

  /** [[tree]] but its last leaf, `leaf`. */
  private[benchmarks] def nearTree(d: Int, leaf: String): String = if (d == 0) leaf else s"[${tree(d - 1)},${nearTree(d - 1, leaf)}]"

  /** A binary tree of depth `d` of two-key maps over `1`. */
  private def mapTree(d: Int, keys: (String, String) = ("a", "b")): String =
    if (d == 0) "1"
    else {
      val t = mapTree(d - 1, keys)
      s"""{"${keys._1}":$t,"${keys._2}":$t}"""
    }

  private def obj(fields: (String, String)*): String = fields.map((k, x) => s""""$k":$x""").mkString("{", ",", "}")
  private def list(xs:    Seq[String]): String = xs.mkString("[", ",", "]")
  private def text(s:     String): String = s""""$s""""

  private val symbols = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

  /** Keys over `symbols` of `length` characters, in the symbols' order, the first character slowest. */
  private def words(length: Int): LazyList[String] =
    if (length == 0) LazyList("") else words(length - 1).flatMap(prefix => LazyList.from(symbols).map(prefix + _))

  /** The first `n` keys: every key of one character, then of two, then of three: in neither code-point nor length order. */
  private def keys(n: Int): Vector[String] = LazyList.from(1).flatMap(words).take(n).toVector

  private def keyed(ks: Vector[String]): String = obj(ks.map(_ -> "1")*)

  /**
   * A map of `n` short keys ([[keys]]) holding `value` under each, or `last` under the last of [[keys]], the last its JSON
   * holds: for these maps not `zz`, the key a map's comparison visits last.
   */
  private def keyedWith(n: Int, value: String, last: String): String = {
    val ks = keys(n)
    obj((ks.init.map(_ -> value) :+ (ks.last -> last))*)
  }

  /** The equality suite's map of 16,384 short keys, each holding 1, or 2 under the last of [[keys]] when `differing`. */
  private[benchmarks] def shortKeyed(differing: Boolean): String = keyedWith(16384, "1", if (differing) "2" else "1")

  /**
   * keyed-maps' map of 8192 keys, each holding `[[1, 1], [1, 1]]`, or `[[1, 1], [1, 2]]` under the last of [[keys]] when
   * `differing`.
   */
  private[benchmarks] def nestedKeyed(differing: Boolean): String =
    keyedWith(8192, "[[1,1],[1,1]]", if (differing) "[[1,1],[1,2]]" else "[[1,1],[1,1]]")

  // ---------------------------------------------------------------- cases

  private def evaluate(name: String, group: String, program: Json, baseline: Json, data: String, adjust: Long): GasCase =
    GasCase(name, group, program.noSpaces, baseline.noSpaces, data, adjust)

  /** `{op: [a, b]}` against `[a, b]`, under the same bindings. */
  private def two(name: String, op: String, bindings: List[(String, Json)], a: Json, b: Json): GasCase =
    evaluate(name, op, let(bindings, call(op, a, b)), let(bindings, Json.arr(a, b)), "null", array(2))

  /** `{op: [a0, a1]}` against `[a0, a1]`, over the data. */
  private def decoded(name: String, op: String, data: String): GasCase =
    evaluate(name, op, call(op, v("a0"), v("a1")), Json.arr(v("a0"), v("a1")), data, array(2))

  /** `{unique: [a0]}` against `a0`, over the data: the baseline is the read alone. */
  private def uniqueOfData(name: String, data: String): GasCase =
    evaluate(name, "unique", call("unique", v("a0")), v("a0"), data, 0L)

  private def uniqueOf(name: String, bindings: List[(String, Json)], elements: Json*): GasCase =
    evaluate(
      name,
      "unique",
      let(bindings, call("unique", Json.fromValues(elements))),
      let(bindings, Json.arr(Json.fromValues(elements))),
      "null",
      array(1)
    )

  private def intersectOf(name: String, bindings: List[(String, Json)], xs: Json, ys: Json): GasCase =
    evaluate(name, "intersect", let(bindings, call("intersect", xs, ys)), let(bindings, Json.arr(xs, ys)), "null", array(2))

  /** x and y, each built by `build` on its own: equal, and sharing nothing with each other. */
  private def twice(build: Json): List[(String, Json)] = List("x" -> build, "y" -> build)

  /** `k` copies, or `1 copy`. */
  private def copies(k: Int, adjective: String = ""): String = if (k == 1) s"1 ${adjective}copy" else s"$k ${adjective}copies"

  /** `==`, `!=` and `===`: R7's equal DAGs (red-team finding R7), its shapes that do the most work per gas, and data. */
  private lazy val equality: List[GasCase] =
    List(12, 20, 21).map(d => two(s"==: [acc, acc] x$d from [1], built twice", "==", twice(doubled(d, one)), v("$x"), v("$y"))) ++
    List("!=", "===").map(op => two(s"$op: [acc, acc] x20 from [1], built twice", op, twice(doubled(20, one)), v("$x"), v("$y"))) ++
    List(
      // a full walk to a difference in the last leaf
      two(
        "==: [acc, acc] x20 against one differing in the last leaf",
        "==",
        List("x" -> doubled(20, one), "m" -> near(20, one, ints(2))),
        v("$x"),
        v("$m.p")
      ),
      two("==: [acc x16] x5 from [1], built twice", "==", twice(doubled(5, one, 16)), v("$x"), v("$y")),
      two("==: [acc, acc] x20 from [[]], built twice", "==", twice(doubled(20, Json.arr(Json.arr()))), v("$x"), v("$y")),
      two(
        "==: [acc, acc] x20 from a literal one-text array, built twice",
        "==",
        twice(doubled(20, Json.obj("literal" -> Json.arr("a".asJson)))),
        v("$x"),
        v("$y")
      ),
      two("==: {a: acc, b: acc} x19 from [1], built twice", "==", twice(doubledMap(19, one)), v("$x"), v("$y")),
      decoded("==: data binary trees of depth 17, unshared", "==", obj("a0" -> tree(17), "a1" -> tree(17))),
      decoded("==: data maps of 16,384 short keys, unshared", "==", obj("a0" -> shortKeyed(false), "a1" -> shortKeyed(false))),
      decoded("==: data map trees of depth 15, unshared", "==", obj("a0" -> mapTree(15), "a1" -> mapTree(15)))
    ) ++ held ++ walkOrder

  /** `e` evaluated `m` times: `{map: [[0, ..., m - 1], e]}`, an array of its `m` values. */
  private def repeated(m: Int)(e: Json): Json = call("map", numbers(m), e)

  /**
   * Ownership patterns Rust's equality memo is sensitive to (docs/specs/jlvm.md §7 holds the charge; the memo is Rust's
   * implementation): values wrapped while the data still holds them, map trees updated while held, brooms (255 or 240
   * arrays, each holding the next, over one payload) at its record bound and over light trees, and a spine every node
   * of which a list also holds. Where one comparison is too little to time against building its arguments (the
   * baseline builds them too), the case compares them many times: the brooms over a text 64 times (one comparison nets
   * about 2 ms against 14 to 18 ms of building), and the spine 4096 times (one nets 5 to 10 µs against about 1 ms).
   */
  private lazy val held: List[GasCase] = {
    val m = 64
    def updated(path: String) = call("setKey", v(path), "z".asJson, Json.fromInt(1))
    def brooms(levels: Int, over: String) =
      call("map", numbers(m), call("reduce", numbers(levels), Json.arr(v("$accumulator")), v(over)))
    // compared once, or `comparisons` times, which the name then says
    def broomsOf(name: String, levels: Int, sides: (String, String), data: String, comparisons: Option[Int] = None) = {
      val read = List(sides._1 -> v(sides._1), sides._2 -> v(sides._2))
      val built = List("x" -> brooms(levels, "$" + sides._1), "y" -> brooms(levels, "$" + sides._2))
      def compared(e: Json) = let(read, let(built, comparisons.fold(e)(repeated(_)(e))))
      val (x, y) = (v("$x"), v("$y"))
      evaluate(
        name + comparisons.fold("")(n => s", compared $n times"),
        "==",
        compared(call("==", x, y)),
        compared(negated(x, y)),
        data,
        comparisons.getOrElse(1) * negatedCost(2)
      )
    }
    val own = 16
    def ownBrooms(side: String) =
      Json.fromValues((0 until own).map(i => call("reduce", numbers(240), Json.arr(v("$accumulator")), v(s"$side$i"))))
    val spines = 250
    val step = Json.obj("n" -> Json.arr(v("$accumulator.n"), Json.fromInt(1)), "h" -> Json.arr(v("$accumulator.n"), v("$accumulator.h")))
    val spine = call("reduce", numbers(spines), step, Json.obj("n" -> one, "h" -> Json.arr()))
    val spineComparisons = 4096
    def times(body: Json) = let(twice(spine), repeated(spineComparisons)(body))
    List(
      evaluate(
        "==: data [a0] and [a1], binary trees of depth 17 the data still holds",
        "==",
        call("==", Json.arr(v("a0")), Json.arr(v("a1"))),
        Json.arr(Json.arr(v("a0")), Json.arr(v("a1"))),
        obj("a0" -> tree(17), "a1" -> tree(17)),
        array(2)
      ),
      evaluate(
        "==: data map trees of depth 15, each given a new key while the data holds it",
        "==",
        call("==", updated("a0"), updated("a1")),
        Json.arr(updated("a0"), updated("a1")),
        obj("a0" -> mapTree(15), "a1" -> mapTree(15)),
        array(2)
      ),
      // a text of 2^16 - 1 bytes is the lightest payload the memo records, so every array above it is recorded too
      broomsOf(
        s"==: $m brooms of 255 arrays over a 65,535-byte text, built twice",
        255,
        ("p", "q"),
        obj("p" -> text("h" * 65535), "q" -> text("h" * 65535)),
        Some(m)
      ),
      // a tree of 65,535 units is too light to record, so each broom walks it in full
      broomsOf(
        s"==: $m brooms of 240 arrays over one tree of depth 15 per side, built twice",
        240,
        ("t", "u"),
        obj("t" -> tree(15), "u" -> tree(15))
      ),
      evaluate(
        s"==: $own brooms of 240 arrays over their own trees of depth 15 from the data, built twice",
        "==",
        let(List("x" -> ownBrooms("t"), "y" -> ownBrooms("u")), call("==", v("$x"), v("$y"))),
        let(List("x" -> ownBrooms("t"), "y" -> ownBrooms("u")), negated(v("$x"), v("$y"))),
        obj((0 until own).map(i => s"t$i" -> tree(15)) ++ (0 until own).map(i => s"u$i" -> tree(15))*),
        negatedCost(2)
      ),
      evaluate(
        s"==: a spine of $spines arrays a list also holds, node by node, compared $spineComparisons times",
        "==",
        times(call("==", v("$x.n"), v("$y.n"))),
        times(Json.arr(v("$x.n"), v("$y.n"))),
        "null",
        spineComparisons * array(2)
      )
    )
  }

  /** A fixed permutation of `0 until n` (Fisher-Yates over a xorshift64 generator from `seed`). */
  private[benchmarks] def shuffled(n: Int, seed: Long): Vector[Int] = {
    @tailrec def go(i: Int, state: Long, xs: Vector[Int]): Vector[Int] =
      if (i <= 0) xs
      else {
        val a = state ^ (state << 13)
        val b = a ^ (a >>> 7)
        val next = b ^ (b << 17)
        val j = java.lang.Long.remainderUnsigned(next, i.toLong + 1).toInt
        go(i - 1, next, xs.updated(i, xs(j)).updated(j, xs(i)))
      }
    go(n - 1, seed, Vector.range(0, n))
  }

  /**
   * How a program building a tree a level at a time ([[LevelBuilt]]) takes each parent's children from the level below:
   * in order, so siblings lie side by side and each level in order, or in a fixed shuffled order, so every parent's
   * children lie at random places in the level below. `how` names the order in a case's name.
   */
  private[benchmarks] enum Layout(val how: String) {
    case Shuffled extends Layout("in a shuffled order")
    case InOrder extends Layout("in order")

    /** A level of `n` nodes as its parents take them, two to a parent: indices into it. */
    def order(n: Int): Vector[Int] = this match {
      case Shuffled => shuffled(n, 0x2545f4914f6cdd1dL + n)
      case InOrder  => Vector.range(0, n)
    }
  }

  /** Each parent of a level `[[i, j], ...]` (paths into the level below) as `[child i, child j]`. */
  private val levelBody: Json =
    call("map", v("$current"), Json.arr(Json.obj("var" -> v("$current.0")), Json.obj("var" -> v("$current.1"))))

  /**
   * A binary tree of depth `depth` a program builds a level at a time: `[tree(depth)]`, the root in the last level's
   * one-element array. The data holds its lowest level of `[1, 1]` arrays (decoded in order) and, for each level above,
   * its parents' children as paths into the level below (`$accumulator.<i>`), in `layout`'s order; `reduce` builds each
   * level by a `map` over them. In order, a walk meets the nodes in the order they lie. In a shuffled order, it meets
   * them in an order unrelated to where they lie, with no spatial locality, as memory reused out of order can leave a
   * value of any origin. Trees of one depth and layout share `levels`; each is built from a lowest level of its own.
   */
  private[benchmarks] final case class LevelBuilt(depth: Int, layout: Layout) {

    /** Level `level`'s parents' children, two to a parent, as indices into the level below. */
    private def children(level: Int): Vector[Int] = layout.order(1 << (level + 1))

    /** The data's `levels`: each level above the lowest, from the one just above it to the root's. */
    def levels: String =
      list((depth - 2 to 0 by -1).map { level =>
        val c = children(level)
        list((0 until (1 << level)).map(p => list(List(c(2 * p), c(2 * p + 1)).map(i => text(s"$$accumulator.$i")))))
      })

    /** Where the last leaf a walk meets lies in the lowest level: each parent's second child's, from the root down. */
    lazy val last: Int = (0 to depth - 2).foldLeft(0)((p, level) => children(level)(2 * p + 1))

    /** The lowest level: `[1, 1]` arrays, but `lastLeaf` where the last leaf a walk meets lies. */
    def lowest(lastLeaf: String = "[1,1]"): String = list(Vector.fill(1 << (depth - 1))("[1,1]").updated(last, lastLeaf))

    /** The tree, built from the lowest level the data holds at `from`. */
    def build(from: String): Json = call("reduce", v("levels"), levelBody, v(from))

    /** The lowest level as maps: `{a: 1, b: 1}`, but `lastLeaf` where the last leaf a walk meets lies. */
    def lowestMaps(lastLeaf: String = MapLeaf): String = list(Vector.fill(1 << (depth - 1))(MapLeaf).updated(last, lastLeaf))

    /** The tree as maps `{a: child i, b: child j}`, built from the lowest level of maps the data holds at `from`. */
    def buildMaps(from: String): Json = call("reduce", v("levels"), mapLevelBody, v(from))
  }

  /** A level-built map tree's lowest node. */
  private val MapLeaf = """{"a":1,"b":1}"""

  /** Each parent of a level `[[i, j], ...]` as `{a: child i, b: child j}`: a map's walk meets `a`, then `b`. */
  private val mapLevelBody: Json =
    call("map", v("$current"), Json.obj("a" -> Json.obj("var" -> v("$current.0")), "b" -> Json.obj("var" -> v("$current.1"))))

  /**
   * How a level-built case evaluates its operation `times` times over trees built once. [[Kept]] maps over them and
   * returns every value: the walk-order pair's 64 comparisons, as calibrated. [[Last]] folds over them and returns the
   * last value alone, so the case's value is light whatever the operation returns (128 of `unique`'s `[x]` at depth 16
   * would weigh past the 2^24 bound), and is the operation's own: `check` prints `in`'s `false` on both harnesses.
   */
  private enum Repeated(val times: Int) {
    case Kept(n: Int) extends Repeated(n)
    case Last(n: Int) extends Repeated(n)

    def apply(e: Json): Json = this match {
      case Kept(n) => repeated(n)(e)
      case Last(n) => call("reduce", numbers(n), e, Json.Null)
    }
  }

  /**
   * `{op: [args]}` against [[negated]] on level-built trees, evaluated as `each` says over the trees `built` once: the
   * baseline builds them too, so the case times the operations alone, and evaluates them often enough to outweigh that
   * building. ratios.py rejects a round whose two baselines differ by more than 5% of the case's net (its program less
   * its lower baseline), so a net near its baseline fails it as the held rows did. 64 walk-order comparisons outweigh
   * the collections building the trees leaves in a JVM baseline (tens of milliseconds, which at 16 put the baselines
   * more than that apart).
   */
  private def overLevelBuilt(name: String, op: String, built: List[(String, Json)], data: String, each: Repeated, args: Json*): GasCase = {
    def evaluated(e: Json) = let(built, each(e))
    evaluate(name, op, evaluated(call(op, args*)), evaluated(negated(args*)), data, each.times * negatedCost(args.size))
  }

  /** Two level-built trees of depth `depth`, `x` and `y`, from lowest levels of their own, and the data they read. */
  private def pair(depth: Int, layout: Layout): (List[(String, Json)], String) = {
    val t = LevelBuilt(depth, layout)
    (List("x" -> t.build("lx"), "y" -> t.build("ly")), obj("lx" -> t.lowest(), "ly" -> t.lowest(), "levels" -> t.levels))
  }

  /** `x == y`, two equal level-built trees of depth `depth`, compared as `each` says. */
  private def comparedTrees(depth: Int, layout: Layout, each: Repeated): GasCase = {
    val (built, data) = pair(depth, layout)
    overLevelBuilt(
      s"==: binary trees of depth $depth built a level at a time, children taken ${layout.how}, compared ${each.times} times",
      "==",
      built,
      data,
      each,
      v("$x"),
      v("$y")
    )
  }

  /** Two equal binary trees of depth 17, laid out in a walk's order or out of it ([[LevelBuilt]]). */
  private lazy val walkOrder: List[GasCase] = Layout.values.toList.map(comparedTrees(17, _, Repeated.Kept(64)))

  /**
   * The walk-order layouts at other sizes and under other walks: `==` at depths 14 to 16, so the effect of the layout
   * shows against how much of the trees a cache holds; `in`, a needle against near-copies differing only in the last
   * leaf a walk meets (the needle's walk again for every copy, unlike `==`'s one); `unique` and `intersect`, which encode
   * every element to key it; each laid out in order and shuffled, so the layout's effect is isolated. Every tree is
   * built from a lowest level of its own, so none shares a part with another, as the data's unshared trees do. Each case
   * evaluates its operation as often as puts its net, in order, at 7 to 10 times its baseline's building of the trees on
   * Rust locally: at 64 evaluations, depth 14's in-order net was about its baseline. Its value is the last evaluation's.
   */
  private lazy val layouts: List[GasCase] = {
    // unique's and intersect's evaluations, each over both trees
    val (sides, deduplications) = (Layout.values.toList, 192)
    List(14 -> 512, 15 -> 512, 16 -> 384).flatMap((d, n) => sides.map(comparedTrees(d, _, Repeated.Last(n)))) ++
    List(1 -> 512, 4 -> 256, 16 -> 192).flatMap { (k, n) =>
      sides.map { layout =>
        val t = LevelBuilt(14, layout)
        val haystack = (1 to k).map(i => s"c$i")
        overLevelBuilt(
          s"in: binary tree of depth ${t.depth} built a level at a time, children taken ${layout.how}, against ${copies(k)} " +
          s"differing in the last leaf, $n times",
          "in",
          ("x" -> t.build("lx")) :: haystack.map(c => c -> t.build(s"l$c")).toList,
          obj((("lx" -> t.lowest()) +: haystack.map(c => s"l$c" -> t.lowest("[1,2]")) :+ ("levels" -> t.levels))*),
          Repeated.Last(n),
          v("$x"),
          Json.fromValues(haystack.map(c => v("$" + c)))
        )
      }
    } ++ sides.map { layout =>
      val (built, data) = pair(16, layout)
      overLevelBuilt(
        s"unique: [x, y], binary trees of depth 16 built a level at a time, children taken ${layout.how}, $deduplications times",
        "unique",
        built,
        data,
        Repeated.Last(deduplications),
        Json.arr(v("$x"), v("$y"))
      )
    } ++ sides.map { layout =>
      val (built, data) = pair(16, layout)
      overLevelBuilt(
        s"intersect: [x] in [y], binary trees of depth 16 built a level at a time, children taken ${layout.how}, " +
        s"$deduplications times",
        "intersect",
        built,
        data,
        Repeated.Last(deduplications),
        Json.arr(v("$x")),
        Json.arr(v("$y"))
      )
    }
  }

  /** `x in [k near-copies of x]`, from a program: x is `[acc, acc]` `d` times over `[1]`, its copies P(d) of [[near]]. */
  private def againstNearCopies(d: Int, k: Int): GasCase = {
    val b = List("x" -> doubled(d, one), "m" -> near(d, one, ints(2)))
    val haystack = Json.fromValues(Vector.fill(k)(v("$m.p")))
    evaluate(
      s"in: [acc, acc] x$d against ${copies(k)} differing in the last leaf",
      "in",
      let(b, call("in", v("$x"), haystack)),
      let(b, Json.arr(v("$x"), haystack)),
      "null",
      array(2)
    )
  }

  /**
   * `in`: a needle against near-copies differing only in their last leaf, so each element is walked in full, at 1 to
   * 16 elements, from a program (shared parts) and from the data (unshared): the charge is (k + 1)/k a node pair for k
   * elements, against 2 for `==`. R7's `x in [y]`, and its x19 against 8 near-copies (16 of x19 would weigh past the
   * result-weight bound, so the sweep is of x18).
   */
  private lazy val membership: List[GasCase] =
    List(12, 20, 21).map { d =>
      val b = twice(doubled(d, one))
      evaluate(
        s"in: [acc, acc] x$d in [it, built again]",
        "in",
        let(b, call("in", v("$x"), Json.arr(v("$y")))),
        let(b, Json.arr(v("$x"), Json.arr(v("$y")))),
        "null",
        array(2)
      )
    } ++ (againstNearCopies(19, 8) :: List(1, 2, 4, 8, 16).map(againstNearCopies(18, _))) ++ List(1, 2, 4, 8, 16).map { k =>
      decoded(
        s"in: data tree of depth 14 against ${copies(k, "unshared ")} differing in the last leaf",
        "in",
        obj("a0" -> tree(14), "a1" -> list(Vector.fill(k)(nearTree(14, "2"))))
      )
    }

  /**
   * `unique` and `intersect` on nested values: both key every element by its canonical encoding, so their cost follows
   * the expanded weight, which they are charged by, however much the value shares.
   */
  private lazy val deduplication: List[GasCase] = {
    val x18 = twice(doubled(18, one))
    val big = (BigInt(2).pow(4095) + 12345).toString
    val nearCopies = (2 to 9).map(k => v(s"$$m$k.p"))
    val near16 = ("x" -> doubled(16, one)) :: (2 to 9).map(k => s"m$k" -> near(16, one, ints(k))).toList
    List(
      uniqueOf("unique: [x, y], [acc, acc] x18, built twice", x18, v("$x"), v("$y")),
      intersectOf("intersect: [x] in [y], [acc, acc] x18, built twice", x18, Json.arr(v("$x")), Json.arr(v("$y"))),
      uniqueOfData("unique: data [x, y], binary trees of depth 16, unshared", obj("a0" -> list(List(tree(16), tree(16))))),
      decoded(
        "intersect: data [x] in [y], binary trees of depth 16, unshared",
        "intersect",
        obj("a0" -> list(List(tree(16))), "a1" -> list(List(tree(16))))
      ),
      uniqueOf("unique: [x, y], {a: acc, b: acc} x17, built twice", twice(doubledMap(17, one)), v("$x"), v("$y")),
      uniqueOfData("unique: data [x, y], map trees of depth 14, unshared", obj("a0" -> list(List(mapTree(14), mapTree(14))))),
      uniqueOf("unique: [x, y], [acc x16] x5, built twice", twice(doubled(5, one, 16)), v("$x"), v("$y")),
      uniqueOf("unique: [x, y], [acc, acc] x18 from [[]], built twice", twice(doubled(18, Json.arr(Json.arr()))), v("$x"), v("$y")),
      uniqueOf(
        "unique: [x, y], [acc, acc] x17 from a one-text array, built twice",
        twice(doubled(17, Json.obj("literal" -> Json.arr("a".asJson)))),
        v("$x"),
        v("$y")
      ),
      // near-copies: distinct keys sharing all but their last leaf
      uniqueOf("unique: x16 and 8 copies differing in the last leaf", near16, (v("$x") +: nearCopies)*),
      intersectOf("intersect: [x16] in 8 copies differing in the last leaf", near16, Json.arr(v("$x")), Json.fromValues(nearCopies)),
      uniqueOfData(
        "unique: data tree d13 and 8 unshared copies differing in the last leaf",
        obj("a0" -> list(tree(13) +: (2 to 9).map(k => nearTree(13, k.toString))))
      ),
      // maps whose own order is not their encoded keys': keys of mixed lengths, so every map is sorted when encoded
      uniqueOfData(
        "unique: data [x, y], maps of 16,384 keys of 1-3 characters, unshared",
        obj("a0" -> list(List(keyed(keys(16384)), keyed(keys(16384)))))
      ),
      uniqueOfData(
        "unique: data [x, y], map trees {aa, b} of depth 14, unshared",
        obj("a0" -> list(List(mapTree(14, ("aa", "b")), mapTree(14, ("aa", "b")))))
      ),
      uniqueOf("unique: [x, y], {aa: acc, b: acc} x17, built twice", twice(doubledMap(17, one, ("aa", "b"))), v("$x"), v("$y")),
      uniqueOfData(
        "unique: data [x, y], 256 4096-bit integers each",
        obj("a0" -> list(List(list(Vector.fill(256)(big)), list(Vector.fill(256)(big)))))
      )
    )
  }

  // ---------------------------------------------------------------- commitments of level-built trees

  private def fixture[E <: FixtureFailure.Cause, A](e: Either[E, A]): A = FixtureFailure.get(e)
  private def rendered(value:                          CanonicalValue): String = fixture(JsonSurface.render(value))
  private def hashed(value:                            CanonicalValue) = TrieHashing[Sha256].valueOf(fixture(ValueCommitment.source(value)))

  /**
   * `merkle_verify`, `trie_verify`, `trie_prefix_verify` and `trie_range_verify` committing a level-built tree of depth
   * 16 ([[LevelBuilt]]), laid out in order and shuffled: each streams the claim's ValueCommitment encoding into its hash,
   * the walk the result encoding takes, under a proof of that tree which verifies. The Merkle tree has 16 leaves, the
   * tree its third; the trie 16 entries under 32-byte keys from hashing, the tree the value of the sixth in key order,
   * which the prefix (its whole key) and the range (to the seventh) list alone. Evaluated 192 times, as `unique`'s and
   * `intersect`'s layout rows encode trees of that depth; each case's value is its last evaluation's, `true`.
   */
  private lazy val commitments: List[GasCase] = {
    val (depth, n) = (16, 192)
    val claim = fixture(JsonSurface.parse(s"[${tree(depth)}]"))
    val merkle = fixture(
      MerkleTree.fromLeaves[Sha256, CanonicalValue](List.tabulate(16)(i => if (i == 2) claim else CBytes(ByteVector.fromInt(i))))
    )
    val head = fixture(CanonicalValue.map(Vector("root" -> CBytes(merkle.root.bytes), "size" -> fixture(CanonicalValue.int(16)))))
    val inclusion = fixture(merkle.inclusionProof(2L).flatMap(MerkleCodec.encodeInclusion(_)))
    val keys = List.tabulate(16)(i => Hasher[Sha256].digest(ByteVector.fromInt(i)).bytes).sortBy(_.toHex)
    val (key, next) = (keys(5), keys(6))
    val trie = fixture(
      Trie.fromEntries[Sha256](
        fixture(KeyMode.variable(65535)),
        keys.zipWithIndex.map((k, i) => k -> (if (k == key) hashed(claim) else hashed(CBytes(ByteVector.fromInt(i)))))
      )
    )
    val present = fixture(trie.prove(List(key)).flatMap(TrieProofs.encode(_)))
    val prefixed = fixture(trie.prove(Nil, List(key)).flatMap(TrieProofs.encode(_)))
    val ranged = fixture(trie.prove(Nil, Nil, List(key -> Some(next))).flatMap(TrieProofs.encode(_)))
    val entries = Json.arr(Json.arr(v("key"), v("$x")))
    Layout.values.toList.flatMap { layout =>
      val t = LevelBuilt(depth, layout)
      val built = List("x" -> t.build("lx"))
      def data(fields: (String, CanonicalValue)*) =
        obj((List("lx" -> t.lowest(), "levels" -> t.levels) ++ fields.map((k, value) => k -> rendered(value)))*)
      val trieData = data(
        "mode"     -> fixture(CanonicalValue.map(Vector("variable" -> fixture(CanonicalValue.int(65535))))),
        "root"     -> CBytes(trie.root.bytes),
        "key"      -> CBytes(key),
        "next"     -> CBytes(next),
        "present"  -> present,
        "prefixed" -> prefixed,
        "ranged"   -> ranged
      )
      def committed(op: Op, what: String, data: String, args: Json*) =
        overLevelBuilt(
          s"${op.wire}: $what a binary tree of depth $depth built a level at a time, children taken ${layout.how}, $n times",
          op.wire,
          built,
          data,
          Repeated.Last(n),
          args*
        )
      List(
        committed(Op.MerkleVerify, "leaf 2 of 16,", data("head" -> head, "proof" -> inclusion), v("head"), v("$x"), v("proof")),
        committed(Op.TrieVerify, "present, 32-byte keys, its value", trieData, v("mode"), v("root"), v("key"), v("$x"), v("present")),
        committed(
          Op.TriePrefixVerify,
          "1 entry, 32-byte keys, its value",
          trieData,
          v("mode"),
          v("root"),
          v("key"),
          entries,
          v("prefixed")
        ),
        committed(
          Op.TrieRangeVerify,
          "1 entry, 32-byte keys, its value",
          trieData,
          v("mode"),
          v("root"),
          v("key"),
          v("next"),
          entries,
          v("ranged")
        )
      )
    }
  }

  // ---------------------------------------------------------------- nodes against payload units

  /**
   * An array of `n` scalars a program gathers from a source array the data holds, reading each element by a path, in
   * `layout`'s order, as [[LevelBuilt]] takes a tree's children: in order, its elements lie side by side as the source's
   * do; shuffled, a walk meets them in an order unrelated to where they lie. Either way the array holds the same
   * scalars in the same order (its source places them so), and only where they lie differs. Each array is gathered from
   * a source of its own, so none shares an element with another.
   */
  private[benchmarks] final case class Gathered(n: Int, layout: Layout) {

    /** The source index of each element, in the array's order. */
    def order: Vector[Int] = layout.order(n)

    /** The data's `paths`: one level of paths into the source, in the array's order. */
    def paths: String = list(List(list(order.map(i => text(s"$$accumulator.$i")))))

    /** Each source index's place in the array: the inverse of [[order]]. */
    def places: Vector[Int] = order.zipWithIndex.sortBy(_._1).map(_._2)

    /** The source of `scalars`, as JSON text: index `order(k)` holds the `k`th scalar, so the array is `0, 1, ...`. */
    def source(scalars: Scalars): String = list(places.map(scalars.element))

    /** The array, gathered from the source the data holds at `from`. */
    def build(from: String): Json =
      call("reduce", v("paths"), call("map", v("$current"), Json.obj("var" -> v("$current"))), v(from))
  }

  /**
   * The scalars a [[Gathered]] array holds, each distinct: small integers, 64-bit integers or texts of 8 characters.
   * Rust caches an integer's value in the array itself when it is under 64 bits, so `==` and `in` read the small
   * integers where the gathered array lies whatever the order gathered: on Rust those shuffled rows are contiguous
   * controls. (`unique` copies each integer, which updates its shared payload's count where the source put it.) It reads
   * a 64-bit integer and a text through a pointer, where the source put them.
   */
  private[benchmarks] enum Scalars(val what: String) {
    case Integers extends Scalars("small integers")
    case Wide extends Scalars("64-bit integers")
    case Texts extends Scalars("8-character texts")

    /** The array's `i`th scalar, as JSON text. */
    def element(i: Int): String = this match {
      case Integers => (1000000 + i).toString
      case Wide     => ((BigInt(1) << 63) + i).toString
      case Texts    => text(f"t$i%07d")
    }
  }

  /**
   * Arrays of 32,768 scalars, small integers, 64-bit integers or 8-character texts, gathered in order and shuffled
   * ([[Gathered]]), under `==`, `in` (a needle against one equal copy), `unique` and `intersect`: each element is one
   * node, so a node unit charges them as Weight does for the small integers, and the wider ones' limbs and the texts'
   * bytes are payload. Shuffled, does a scalar leaf cost as a container node does? Each operation is evaluated over
   * arrays the baseline gathers too, as often as the layout rows' trees of about as many nodes, more for the walks,
   * whose flat elements are cheaper to visit than to gather.
   */
  private lazy val scattered: List[GasCase] = {
    val n = 32768
    val (walks, deduplications) = (2048, 256)
    for {
      scalars <- Scalars.values.toList
      layout  <- Layout.values.toList
      c <- {
        val g = Gathered(n, layout)
        val what = s"of 32,768 ${scalars.what} gathered ${layout.how}"
        val built = List("x" -> g.build("sx"), "y" -> g.build("sy"))
        val data = obj("sx" -> g.source(scalars), "sy" -> g.source(scalars), "paths" -> g.paths)
        def over(name: String, op: String, times: Int, args: Json*) =
          overLevelBuilt(s"$op: $name, $times times", op, built, data, Repeated.Last(times), args*)
        List(
          over(s"x and y, arrays $what", "==", walks, v("$x"), v("$y")),
          over(s"x in [y], arrays $what", "in", walks, v("$x"), Json.arr(v("$y"))),
          over(s"x, an array $what", "unique", deduplications, v("$x")),
          over(s"x in y, arrays $what", "intersect", deduplications, v("$x"), v("$y"))
        )
      }
    } yield c
  } ++ mapLayouts

  /**
   * Map trees `{a, b}` of depth 14 built a level at a time ([[LevelBuilt]]), in order and shuffled, as the layout rows'
   * arrays are: `==` 512 times, and `in`, a needle against 4 near-copies differing in the last leaf a walk meets, 256
   * times. Each map node holds two one-byte keys, payload in Weight that the map walk compares.
   */
  private lazy val mapLayouts: List[GasCase] = Layout.values.toList.flatMap { layout =>
    val t = LevelBuilt(14, layout)
    val trees = s"map trees {a, b} of depth 14 built a level at a time, children taken ${layout.how}"
    val haystack = (1 to 4).map(i => s"c$i")
    List(
      overLevelBuilt(
        s"==: $trees, compared 512 times",
        "==",
        List("x" -> t.buildMaps("lx"), "y" -> t.buildMaps("ly")),
        obj("lx" -> t.lowestMaps(), "ly"   -> t.lowestMaps(), "levels" -> t.levels),
        Repeated.Last(512),
        v("$x"),
        v("$y")
      ),
      overLevelBuilt(
        s"in: ${trees.replaceFirst("trees", "tree")}, against 4 copies differing in the last leaf, 256 times",
        "in",
        ("x" -> t.buildMaps("lx")) :: haystack.map(c => c -> t.buildMaps(s"l$c")).toList,
        obj((("lx" -> t.lowestMaps()) +: haystack.map(c => s"l$c" -> t.lowestMaps("""{"a":1,"b":2}""")) :+ ("levels" -> t.levels))*),
        Repeated.Last(256),
        v("$x"),
        Json.fromValues(haystack.map(c => v("$" + c)))
      )
    )
  }

  /** A rational's decimal text: `p / 5^k`, which terminates after `k` digits. */
  private def overFive(p: BigInt, k: Int): String = new java.math.BigDecimal((p << k).bigInteger, k).toPlainString

  /** `p`, or `p + 1` if 5 divides `p`: over `5^k`, a numerator in lowest terms. */
  private[benchmarks] def coprimeToFive(p: BigInt): BigInt = if (p % 5 == 0) p + 1 else p

  /** `k` of the payload suite's rationals, `p / 5^k`. */
  private[benchmarks] val PayloadFives = 9990

  /** The payload suite's rational numerators: each 23,201 bits, none divisible by 5, so each rational's parts. */
  private[benchmarks] val payloadNumerators: Vector[BigInt] =
    Vector.tabulate(64)(i => coprimeToFive(GasCases.word(23201, 8001 + i)))

  /**
   * A value of the payload suite: what its rows name it, its JSON text, the same shape differing from it (a text's or
   * byte string's last byte, each number's low bits, so no number is in both), and whether it is an array of numbers,
   * which `unique` and `intersect` also key element by element.
   */
  private[benchmarks] final case class Payload(what: String, value: String, differing: String, numbers: Boolean)

  private[benchmarks] lazy val payloadValues: List[Payload] = {
    val integers = Vector.tabulate(64)(i => GasCases.word(33219, 7001 + i))
    def rationals(ps: Vector[BigInt]) = list(ps.map(overFive(_, PayloadFives)))
    List(
      Payload("texts of 65,535 bytes", text("h" * 65535), text("h" * 65534 + "i"), false),
      Payload("byte strings of 65,535 bytes", text("0x" + "a5" * 65535), text("0x" + "a5" * 65534 + "a6"), false),
      Payload(
        "arrays of 64 integers of 33,219 bits",
        list(integers.map(_.toString)),
        list(integers.map(i => (i ^ 1).toString)),
        true
      ),
      Payload(
        s"arrays of 64 rationals of 23,201 bits over 5^$PayloadFives",
        rationals(payloadNumerators),
        rationals(payloadNumerators.map(p => coprimeToFive(p + 1))),
        true
      )
    )
  }

  /**
   * Values whose weight is nearly all payload, each read from the data twice (equal, unshared): a text and a byte
   * string of 65,535 bytes (one node each), and arrays of 64 integers of 33,219 bits (`MAX_INTEGER_BITS`, 520 units a
   * node) and of 64 rationals whose parts are about 23,200 bits (726 units a node, the widest that still write as a
   * terminating decimal of at most 10,000 digits). Under `==`, `in` (a needle against one equal copy), `unique` and
   * `intersect`, each evaluated as often as puts its charge near the layout rows'; the numbers' arrays are also
   * deduplicated element by element. A node unit
   * charges these a node for each value; Weight charges their bytes and limbs.
   */
  private lazy val payloads: List[GasCase] = {
    val built = List("x" -> v("a0"), "y" -> v("a1"))
    def over(data: String)(name: String, op: String, times: Int, args: Json*) =
      overLevelBuilt(s"$op: data $name, unshared, $times times", op, built, data, Repeated.Last(times), args*)
    payloadValues.flatMap {
      case Payload(what, value, _, numbers) =>
        def at(name: String, op: String, times: Int, args: Json*) = over(obj("a0" -> value, "a1" -> value))(name, op, times, args*)
        List(
          at(what, "==", 1024, v("$x"), v("$y")),
          at(s"x in [y], $what", "in", 1024, v("$x"), Json.arr(v("$y"))),
          at(s"[x, y], $what", "unique", 512, Json.arr(v("$x"), v("$y"))),
          at(s"[x] in [y], $what", "intersect", 512, Json.arr(v("$x")), Json.arr(v("$y")))
        ) ++ List(
          // the numbers' arrays element by element: each number its own key
          at(s"x, ${what.replaceFirst("arrays", "an array")}", "unique", 512, v("$x")),
          at(s"x in y, $what", "intersect", 512, v("$x"), v("$y"))
        ).filter(_ => numbers)
    }
  }

  /**
   * `merkle_verify` and `trie_verify` committing a text of 65,535 bytes, one node of payload, as [[commitments]] commit
   * a level-built tree: leaf 2 of 16, and the value of the sixth of 16 entries under 32-byte keys from hashing, each
   * under a proof that verifies, evaluated 192 times.
   */
  private lazy val payloadCommitments: List[GasCase] = {
    val n = 192
    val long = "h" * 65535
    val claim = fixture(JsonSurface.parse(text(long)))
    val merkle = fixture(
      MerkleTree.fromLeaves[Sha256, CanonicalValue](List.tabulate(16)(i => if (i == 2) claim else CBytes(ByteVector.fromInt(i))))
    )
    val head = fixture(CanonicalValue.map(Vector("root" -> CBytes(merkle.root.bytes), "size" -> fixture(CanonicalValue.int(16)))))
    val inclusion = fixture(merkle.inclusionProof(2L).flatMap(MerkleCodec.encodeInclusion(_)))
    val keys = List.tabulate(16)(i => Hasher[Sha256].digest(ByteVector.fromInt(i)).bytes).sortBy(_.toHex)
    val key = keys(5)
    val trie = fixture(
      Trie.fromEntries[Sha256](
        fixture(KeyMode.variable(65535)),
        keys.zipWithIndex.map((k, i) => k -> (if (k == key) hashed(claim) else hashed(CBytes(ByteVector.fromInt(i)))))
      )
    )
    val present = fixture(trie.prove(List(key)).flatMap(TrieProofs.encode(_)))
    val built = List("x" -> v("text"))
    def data(fields: (String, CanonicalValue)*) =
      obj((("text" -> text(long)) +: fields.map((k, value) => k -> rendered(value)))*)
    def committed(op: Op, what: String, data: String, args: Json*) =
      overLevelBuilt(s"${op.wire}: $what a text of 65,535 bytes from the data, $n times", op.wire, built, data, Repeated.Last(n), args*)
    List(
      committed(Op.MerkleVerify, "leaf 2 of 16,", data("head" -> head, "proof" -> inclusion), v("head"), v("$x"), v("proof")),
      committed(
        Op.TrieVerify,
        "present, 32-byte keys, its value",
        data(
          "mode"    -> fixture(CanonicalValue.map(Vector("variable" -> fixture(CanonicalValue.int(65535))))),
          "root"    -> CBytes(trie.root.bytes),
          "key"     -> CBytes(key),
          "present" -> present
        ),
        v("mode"),
        v("root"),
        v("key"),
        v("$x"),
        v("present")
      )
    )
  }

  /**
   * Maps of 8192 keys of 1 to 3 characters ([[keys]]), each key's value `[[1, 1], [1, 1]]`, read from the data twice
   * (equal, unshared): 65,537 nodes, and 20,608 bytes of keys that Weight counts as payload and the map walk compares.
   * Under `==`, `in` (a needle against one equal copy), `unique` and `intersect`.
   */
  private lazy val keyedMaps: List[GasCase] = {
    val m = nestedKeyed(false)
    val what = "maps of 8192 keys of 1-3 characters, each [[1, 1], [1, 1]]"
    val built = List("x" -> v("a0"), "y" -> v("a1"))
    val data = obj("a0" -> m, "a1" -> m)
    def over(name: String, op: String, times: Int, args: Json*) =
      overLevelBuilt(s"$op: data $name, unshared, $times times", op, built, data, Repeated.Last(times), args*)
    List(
      over(what, "==", 256, v("$x"), v("$y")),
      over(s"x in [y], $what", "in", 256, v("$x"), Json.arr(v("$y"))),
      over(s"[x, y], $what", "unique", 128, Json.arr(v("$x"), v("$y"))),
      over(s"[x] in [y], $what", "intersect", 128, Json.arr(v("$x")), Json.arr(v("$y")))
    )
  }

  lazy val all: List[GasCase] =
    equality ++ membership ++ deduplication ++ layouts ++ commitments ++ scattered ++ payloads ++ payloadCommitments ++ keyedMaps
}
