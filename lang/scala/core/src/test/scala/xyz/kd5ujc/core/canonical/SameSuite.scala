package xyz.kd5ujc.core.canonical

import cats.Show

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.numerics.Ratio
import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import org.scalacheck.rng.Seed
import scodec.bits.ByteVector
import weaver.SimpleIOSuite
import weaver.scalacheck.{CheckConfig, Checkers}

/**
 * [[CanonicalValue.same]] against the case classes' derived equality (`==`), which it replaces in the JLVM, and against
 * the canonical encoding, which is the identity of a value: on pairs built apart that are equal, that differ in a few
 * places, that share parts, that differ in kind, and that were built through different paths. `same` tells containers
 * apart by the weights and depths they cached when they were built, so every path that builds one must cache what the
 * others do for an equal value; and it reads two maps' entries in step, so every [[KeyOrder]] must order them alike.
 * Its stack is checked in [[SameStackSuite]].
 */
object SameSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = CheckConfig.default.withMinimumSuccessful(2000)

  private def t(s:     String): CText = CanonicalValue.text(s).fixture
  private def arr(vs:  CanonicalValue*): CArray = CanonicalValue.array(vs.toVector).fixture
  private def obj(kvs: (String, CanonicalValue)*): CMap = CanonicalValue.map(kvs.toVector).fixture
  private def rat(n:   BigInt, d: BigInt): CanonicalValue = CanonicalValue.number(Ratio.of(n, d).fixture).fixture

  /** A scalar equal to `s` but built again, so the two share no object (but `CNull`, of which there is one). */
  private def rebuilt(s: Scalar): CanonicalValue = s match {
    case CNull        => CNull
    case CBool(b)     => CBool(b)
    case CInt(n)      => CanonicalGens.int(BigInt(n.toByteArray))
    case CRational(r) => rat(BigInt(r.numerator.toByteArray), BigInt(r.denominator.toByteArray))
    case CText(x)     => t(new String(x.toCharArray))
    case CBytes(b)    => CBytes(ByteVector(b.toArray))
  }

  /**
   * Two values built apart, equal but where `change` (the chance at each node) replaces the second's node with another
   * value of a nearby shape: a scalar by another scalar, an array by one with an element more or fewer or changed, a map
   * by one with a key renamed. A change can leave the two equal by chance; the oracles decide.
   */
  private def twins(depth: Int, change: Double): Gen[(CanonicalValue, CanonicalValue)] = {
    val changed = Gen.prob(change)
    if (depth <= 0)
      Gen.zip(CanonicalGens.scalar, changed, CanonicalGens.scalar).map {
        case (s: Scalar, true, other) => (s, other)
        case (s: Scalar, false, _)    => (s, rebuilt(s))
        case (s, _, other)            => (s, other)
      }
    else
      Gen.frequency(
        3 -> twins(0, change),
        1 -> Gen.choose(0, 4).flatMap(Gen.listOfN(_, twins(depth - 1, change))).flatMap { pairs =>
          val (as, bs) = pairs.unzip
          Gen.zip(changed, Gen.choose(0, 2), CanonicalGens.scalar).map {
            case (true, 0, extra)                => (arr(as*), arr((bs :+ extra)*))
            case (true, 1, _) if bs.nonEmpty     => (arr(as*), arr(bs.init*))
            case (true, _, extra) if bs.nonEmpty => (arr(as*), arr((extra +: bs.tail)*))
            case _                               => (arr(as*), arr(bs*))
          }
        },
        1 -> Gen.choose(0, 4).flatMap(Gen.listOfN(_, Gen.zip(CanonicalGens.text, twins(depth - 1, change)))).flatMap { entries =>
          val unique = entries.groupBy(_._1).values.map(_.head).toList
          Gen.zip(changed, CanonicalGens.text).map {
            case (true, key) if unique.nonEmpty && !unique.exists(_._1 == key) =>
              (
                obj(unique.map { case (k, (a, _)) => k -> a }*),
                obj(((key -> unique.head._2._2) :: unique.tail.map { case (k, (_, b)) => k -> b })*)
              )
            case _ => (obj(unique.map { case (k, (a, _)) => k -> a }*), obj(unique.map { case (k, (_, b)) => k -> b }*))
          }
        }
      )
  }

  private def encoded(v: CanonicalValue): FlatBytes = CanonicalGens.encoded(v)

  private def agrees(a: CanonicalValue, b: CanonicalValue) = {
    val derived = a == b
    expect(CanonicalValue.same(a, b) == derived, s"same disagrees with the derived equality, which says $derived")
      .and(expect(CanonicalValue.same(b, a) == derived, s"same is not symmetric: the derived equality says $derived"))
      .and(expect((encoded(a) == encoded(b)) == derived, s"the encodings disagree with the derived equality, which says $derived"))
  }

  test("agrees with the derived equality and the encoding on equal pairs built apart") {
    forall(twins(4, 0.0)) { case (a, b) => agrees(a, b).and(expect(CanonicalValue.same(a, b), "an equal pair built apart is the same")) }
  }

  test("agrees with the derived equality and the encoding on pairs that differ in a few places") {
    forall(twins(4, 0.15)) { case (a, b) => agrees(a, b) }
  }

  test("agrees with the derived equality and the encoding on independent values") {
    forall(Gen.zip(CanonicalGens.value(3), CanonicalGens.value(3))) { case (a, b) => agrees(a, b) }
  }

  test("agrees on pairs that share parts: a value against itself inside containers, and against a changed copy") {
    forall(twins(3, 0.05)) {
      case (a, b) =>
        agrees(arr(a, b), arr(a, a)).and(agrees(obj("x" -> a, "y" -> b), obj("x" -> a, "y" -> a))).and(agrees(arr(a, a), arr(a, a)))
    }
  }

  pureTest("the changed pairs hold both outcomes, so the property above tests differences as well as equality") {
    // a fixed seed, so the counts are exact: a change to the generator that shifts them shows here
    val sample = Gen.listOfN(2000, twins(4, 0.15)).apply(Gen.Parameters.default, Seed(20261211L)).getOrElse(Nil)
    val equal = sample.count { case (a, b) => a == b }
    val containers = sample.count { case (a, _) => a.depth > 0 }
    expect
      .same(2000, sample.size)
      .and(expect.same(1427, equal))
      .and(expect.same(823, containers))
  }

  /** `[acc, acc]` `n` times from `leaf`: a value of weight about 2^n held in n + 1 nodes. */
  private def doubled(n: Int, leaf: CanonicalValue): CanonicalValue = (1 to n).foldLeft(leaf)((v, _) => arr(v, v))

  /** Equal to [[doubled]] but for its last leaf, `last`: `[doubled(n - 1), near(n - 1)]`. */
  private def near(n: Int, leaf: CanonicalValue, last: CanonicalValue): CanonicalValue =
    (1 to n).foldLeft((leaf, last)) { case ((d, p), _) => (arr(d, d), arr(d, p)) }._2

  pureTest("shared parts: values doubled 16 times and built twice are the same; one differing in its last leaf is not") {
    val x = doubled(16, arr(CInt(1)))
    val y = doubled(16, arr(CInt(1)))
    val z = near(16, arr(CInt(1)), arr(CInt(2)))
    expect
      .same(true, CanonicalValue.same(x, y))
      .and(expect.same(x == y, CanonicalValue.same(x, y)))
      .and(expect.same(false, CanonicalValue.same(x, z)))
      .and(expect.same(x == z, CanonicalValue.same(x, z)))
      .and(expect.same(x.weight, z.weight))
      .and(expect.same(false, CanonicalValue.same(z, x)))
  }

  pureTest("kinds and contents that look alike are told apart exactly as the derived equality tells them") {
    val pairs: List[(CanonicalValue, CanonicalValue, Boolean)] = List(
      (CInt(1), rat(BigInt(1), BigInt(2)), false),
      (rat(BigInt(1), BigInt(3)), rat(BigInt(1), BigInt(3)), true),
      (rat(BigInt(1), BigInt(3)), rat(BigInt(2), BigInt(3)), false),
      (CanonicalGens.int(BigInt(2).pow(4095)), CanonicalGens.int(BigInt(2).pow(4095)), true),
      (CanonicalGens.int(BigInt(2).pow(4095)), CanonicalGens.int(-BigInt(2).pow(4095)), false),
      (t("ab"), CBytes(ByteVector('a'.toByte, 'b'.toByte)), false),
      (CBytes(ByteVector(1, 2)), CBytes(ByteVector(1, 2)), true),
      (CBytes(ByteVector(1, 2)), CBytes(ByteVector(1, 3)), false),
      (True, CBool(true), true),
      (True, False, false),
      (CNull, False, false),
      (CanonicalValue.EmptyArray, CanonicalValue.EmptyMap, false),
      (arr(), CanonicalValue.EmptyArray, true),
      (arr(CNull), arr(), false),
      (arr(CNull, CNull), arr(CInt(0)), false),
      (obj("a" -> CInt(1)), obj("b" -> CInt(1)), false),
      (obj("a" -> CInt(1), "b" -> CInt(2)), obj("b" -> CInt(2), "a" -> CInt(1)), true),
      (obj("a" -> CInt(1), "b" -> CInt(2)), obj("a" -> CInt(2), "b" -> CInt(1)), false),
      (obj("a" -> arr(CInt(1))), arr(t("a"), arr(CInt(1))), false),
      (t("é"), t("é"), false)
    )
    pairs.map {
      case (a, b, same) =>
        expect
          .same(same, CanonicalValue.same(a, b))
          .and(expect.same(same, CanonicalValue.same(b, a)))
          .and(expect.same(same, a == b))
    }
      .reduce(_ and _)
  }

  pureTest("arrays on both sides of the size read by index are the same when built twice, and differ wherever one does") {
    def ints(n: Int, changed: Option[Int]): CanonicalValue =
      arr((0 until n).map(i => CanonicalGens.int(BigInt(if (changed.contains(i)) -i - 1 else i)))*)
    List(0, 1, 31, 32, 33, 64, 1025, 8000).map { n =>
      val positions = List(0, n / 2, n - 1).filter(at => at >= 0 && at < n).distinct
      positions.map { at =>
        expect
          .same(false, CanonicalValue.same(ints(n, None), ints(n, Some(at))))
          .and(expect.same(false, CanonicalValue.same(ints(n, Some(at)), ints(n, None))))
          .and(expect.same(ints(n, None) == ints(n, Some(at)), CanonicalValue.same(ints(n, None), ints(n, Some(at)))))
      }
        .foldLeft(expect.same(true, CanonicalValue.same(ints(n, None), ints(n, None))))(_ and _)
        .and(expect.same(true, CanonicalValue.same(obj("a" -> ints(n, None)), obj("a" -> ints(n, None)))))
    }
      .reduce(_ and _)
  }

  pureTest("containers whose weights saturate are told apart by their elements, not by the weights they cached") {
    // weight about 3 * 2^64 in 65 nodes, past the most a weight holds; it is only ever compared with itself, one object
    val d = doubled(64, arr(CInt(1)))
    val wide = CanonicalGens.int(BigInt(2).pow(100))
    val (one, other, oneAgain) = (arr(d, CInt(1)), arr(d, wide), arr(d, CInt(1)))
    val ones = obj("d" -> d, "x" -> CInt(1))
    val wides = obj("d" -> d, "x" -> wide)
    // `updated` recounts a saturated weight rather than adjusting it
    val updated = CanonicalValue.updated(ones, t("x"), wide).fixture
    val pairs = List((one, other, false), (one, oneAgain, true), (ones, wides, false), (wides, updated, true), (ones, updated, false))
    expect
      .same(Weight.Max, d.weight)
      .and(expect.same(List.fill(6)(Weight.Max), List(one, other, oneAgain, ones, wides, updated).map(_.weight)))
      .and(expect.same(List(2L, 1L), List(wide.weight, CInt(1).weight)))
      .and(pairs.map {
        case (a, b, equal) =>
          expect.same(equal, CanonicalValue.same(a, b)).and(expect.same(equal, CanonicalValue.same(b, a))).and(expect.same(equal, a == b))
      }
        .reduce(_ and _))
  }

  /** How a test builds an array again: through one of the paths that make one. */
  private enum ArrayPath {

    /** [[CanonicalValue.array]] of the elements as they are. */
    case Built

    /** Of a vector grown by appending each element, or by prepending each from the last: other trees beneath. */
    case Appended, Prepended

    /** Of a vector sliced out of a longer one, which keeps the longer one's tree. */
    case Sliced

    /** The decoder's own constructor. */
    case Decoded
  }

  /** How a test builds a map again: through one of the paths that make one, each of which caches its weight its own way. */
  private enum MapPath {

    /** [[CanonicalValue.map]], which measures each key; in [[KeyOrder.Default]], or in a counting order. */
    case Built, Counting

    /** `textKeyed`, which takes each key's weight from its text; in [[KeyOrder.Default]], or in a counting order. */
    case TextKeyed, CountingTextKeyed

    /** The decoder's own constructor, which takes each key's weight from its text too. */
    case Decoded

    /** `updated` one entry at a time from the empty map, adding to the weight. */
    case Updated

    /** Built with an entry more, which `removed` then takes away, subtracting from the weight. */
    case Removed

    /** Every value replaced by `updated`, then put back: an entry's weight taken away and added at once. */
    case Restored

    /** `merged` from halves around the empty map, which measures every key again; or over a map of other values, in a counting order. */
    case Merged, CountingMerged

    /** `trustedMap`, for the library's own records, which measures every key again. */
    case Trusted
  }

  private given Show[ArrayPath] = Show.fromToString

  private def throughArray(path: ArrayPath, items: Vector[CanonicalValue]): CanonicalValue = path match {
    case ArrayPath.Built     => CanonicalValue.array(items).fixture
    case ArrayPath.Appended  => CanonicalValue.array(items.foldLeft(Vector.empty[CanonicalValue])(_ :+ _)).fixture
    case ArrayPath.Prepended => CanonicalValue.array(items.foldRight(Vector.empty[CanonicalValue])(_ +: _)).fixture
    case ArrayPath.Sliced =>
      val pad = Vector.fill(70)(CNull: CanonicalValue)
      CanonicalValue.array((pad ++ items ++ pad).slice(pad.size, pad.size + items.size)).fixture
    case ArrayPath.Decoded => CanonicalValue.decodedArray(items)
  }

  /** A map of `entries`, whose keys are unique and whose values are not null, as a map's entries are. */
  private def throughMap(path: MapPath, entries: Vector[(String, CanonicalValue)]): CanonicalValue = {
    val texts = entries.map { case (k, v) => t(k) -> v }
    def put(m: CMap, kvs: Vector[(CText, CanonicalValue)]): CMap = kvs.foldLeft(m) {
      case (acc, (k, v)) => CanonicalValue.updated(acc, k, v).fixture
    }
    path match {
      case MapPath.Built             => CanonicalValue.map(entries).fixture
      case MapPath.Counting          => new CountingKeys().map(entries).fixture
      case MapPath.TextKeyed         => CanonicalValue.textKeyed(texts).fixture
      case MapPath.CountingTextKeyed => CanonicalValue.textKeyed(texts, new CountingKeys).fixture
      case MapPath.Decoded           => CanonicalValue.decodedMap(texts, KeyOrder.Default)
      case MapPath.Updated           => put(CanonicalValue.EmptyMap, texts)
      case MapPath.Removed           =>
        // a key longer than any of the map's, so none of them
        val extra = t("~" * (entries.map(_._1.length).maxOption.getOrElse(0) + 1))
        CanonicalValue.removed(obj((entries :+ (extra.value -> CInt(7)))*), extra)
      case MapPath.Restored => put(put(obj(entries*), texts.map { case (k, _) => k -> CBytes(ByteVector.fill(9)(1)) }), texts)
      case MapPath.Merged =>
        val (l, r) = entries.splitAt(entries.size / 2)
        CanonicalValue.merged(Vector(obj(l*), CanonicalValue.EmptyMap, obj(r*)))
      case MapPath.CountingMerged =>
        CanonicalValue.merged(Vector(obj(entries.map { case (k, _) => k -> CInt(0) }*), obj(entries*)), new CountingKeys)
      case MapPath.Trusted => CanonicalValue.trustedMap(entries.toList)
    }
  }

  /** `v` with every container built again, each through a path chosen at random: a value equal to `v`. */
  private def rebuilt(v: CanonicalValue): Gen[CanonicalValue] = v match {
    case CArray(items) =>
      Gen
        .zip(Gen.sequence[Vector[CanonicalValue], CanonicalValue](items.map(rebuilt)), Gen.oneOf(ArrayPath.values.toSeq))
        .map { case (built, path) => throughArray(path, built) }
    case CMap(entries) =>
      val kvs = entries.toVector
      Gen
        .zip(Gen.sequence[Vector[CanonicalValue], CanonicalValue](kvs.map { case (_, x) => rebuilt(x) }), Gen.oneOf(MapPath.values.toSeq))
        .map { case (built, path) => throughMap(path, kvs.map(_._1).zip(built)) }
    case s: Scalar => Gen.const(s)
  }

  /**
   * [[agrees]] for two values that may have been built through different paths, and, when they are equal, that they
   * cached the same weight and depth: `same` reads those first and takes a difference in either for a difference.
   */
  private def across(a: CanonicalValue, b: CanonicalValue) =
    agrees(a, b).and(
      if (a == b) expect.same(a.weight, b.weight).and(expect.same(a.depth, b.depth))
      else success
    )

  test("a value whose every container is built again through another path is the same value, and caches the same weight and depth") {
    forall(CanonicalGens.value(4).flatMap(v => rebuilt(v).map(v -> _))) {
      case (v, r) =>
        val bytes = encoded(r)
        val decoded = Cbor.decode(bytes).fixture
        val decodedCounting = Cbor.decode(bytes, CanonicalValue.MaxDepth, new CountingKeys).fixture
        val mapped = CanonicalValue.mapScalars(r)(identity)
        expect(r == v, "a value built again is equal to it")
          .and(across(v, r))
          .and(across(r, decoded))
          .and(across(v, decodedCounting))
          .and(across(v, mapped))
          .and(across(decoded, mapped))
    }
  }

  test("a JSON value parsed from its rendering, in either order, is the same value as one built through other paths") {
    forall(CanonicalGens.jsonValue(4).flatMap(v => rebuilt(v).map(v -> _))) {
      case (v, r) =>
        val text = CanonicalJson.render(r).fixture
        val parsed = CanonicalJson.parse(text).fixture
        val parsedCounting = CanonicalJson.parse(text, CanonicalJson.MaxScale, new CountingKeys).fixture
        expect(parsed == v, "a value parsed from its rendering is equal to it")
          .and(across(v, parsed))
          .and(across(r, parsedCounting))
          .and(across(parsed, parsedCounting))
    }
  }

  test("pairs that differ in a few places, each built again through other paths, agree with the derived equality") {
    forall(twins(4, 0.15).flatMap { case (a, b) => Gen.zip(rebuilt(a), rebuilt(b)).map { case (ra, rb) => (a, b, ra, rb) } }) {
      case (a, b, ra, rb) => across(ra, rb).and(across(a, rb)).and(across(ra, b))
    }
  }

  test("arrays of up to 300 integers built through any two paths are the same, and differ where one element does") {
    val path = Gen.oneOf(ArrayPath.values.toSeq)
    forall(Gen.zip(Gen.choose(0, 300), Gen.choose(0, 299), path, path)) {
      case (n, at, p, q) =>
        val ints = Vector.tabulate[CanonicalValue](n)(j => CInt(j.toLong))
        val (a, b) = (throughArray(p, ints), throughArray(q, ints))
        val changed = throughArray(q, if (at < n) ints.updated(at, CInt(-1)) else ints)
        across(a, b)
          .and(expect.same(true, CanonicalValue.same(a, b)))
          .and(across(a, changed))
          .and(expect.same(at >= n, CanonicalValue.same(a, changed)))
    }
  }
}
