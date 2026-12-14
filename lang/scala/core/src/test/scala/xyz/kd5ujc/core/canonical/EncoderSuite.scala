package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.hash.Hasher
import xyz.kd5ujc.numerics.Ratio
import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import scodec.bits.ByteVector
import weaver.scalacheck.{CheckConfig, Checkers}
import weaver.{Expectations, SimpleIOSuite}

/**
 * The one encoder, `Cbor.filled`, in each of its modes, checked without a second encoder to compare it with:
 *
 *   - its bytes kept (`Cbor.encodeWithin`) decode to the value. `Cbor.decode` accepts only a canonical encoding: it
 *     refuses a head longer than its argument needs, an indefinite length, map keys out of the bytewise order of their
 *     encodings or repeated, a null map value, a non-text key, a bignum of at most 8 bytes or with a leading zero, a
 *     rational other than tag 30 over a pair of integers whose denominator is at least 2 and in lowest terms, a float
 *     or simple value, an unknown tag, ill-formed UTF-8, and trailing bytes. So the bytes it reads back as the value
 *     are the value's one canonical encoding;
 *   - absorbed (`Cbor.source`, as `Hasher.digestOf` takes it), it passes on those bytes, every window full but the
 *     last, and they hash alike;
 *   - counted (`Cbor.encodedLength`), it gives their length.
 *
 * For values with every kind of node: arrays past the length read by index, maps whose own order is the encoded keys'
 * and maps whose order is not (by length, and by code point where a surrogate meets a unit from U+E000), integers at
 * every head width and past 64 bits, and encodings that outgrow the array they start in; trees, values with shared
 * parts, and values as deep as a value may be; through windows and first arrays of every length from 1, so every head,
 * UTF-8 sequence and surrogate pair is written across an edge, and byte strings longer than a window.
 */
object EncoderSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = CheckConfig.default.withMinimumSuccessful(2000)

  private def txt(s:   String): CanonicalValue = CanonicalValue.text(s).fixture
  private def arr(vs:  Vector[CanonicalValue]): CanonicalValue = CanonicalValue.array(vs).fixture
  private def obj(kvs: Iterable[(String, CanonicalValue)]): CanonicalValue = CanonicalValue.map(kvs).fixture

  /** Code points either side of every UTF-8 width boundary and of the surrogate range. */
  private val keyChar: Gen[String] =
    Gen.oneOf(
      "a",
      "b",
      "z",
      "\u007f",
      "\u0080",
      "é",
      "߿",
      "ࠀ",
      "퟿",
      "",
      "￿",
      "𐀀",
      "😀",
      "􏿿"
    )

  /** Mostly short keys, of up to 4 characters, so lengths repeat and differ; some long enough to need two length bytes. */
  private val key: Gen[String] = Gen.frequency(
    9 -> Gen.choose(0, 4).flatMap(n => Gen.listOfN(n, keyChar).map(_.mkString)),
    1 -> Gen.choose(250, 300).flatMap(n => Gen.listOfN(n, keyChar).map(_.mkString))
  )

  /** Integers at and either side of every head width, of a `Long`'s range, and past 64 bits to 4096, of both signs. */
  private val integer: Gen[BigInt] = {
    val edges = List(0L, 23L, 24L, 255L, 256L, 65535L, 65536L, (1L << 32) - 1, 1L << 32, Long.MaxValue).map(BigInt(_))
    val wide =
      List(BigInt(1) << 63, BigInt(1) << 64, (BigInt(1) << 64) - 1, (BigInt(1) << 64) + 1, BigInt(1) << 4095, (BigInt(1) << 4096) - 1)
    Gen.oneOf(
      Gen.oneOf(edges ++ wide).flatMap(n => Gen.oneOf(n, -n, -n - 1)),
      CanonicalGens.bigInt,
      Gen
        .choose(65, 4096)
        .flatMap(bits => Gen.long.map(seed => BigInt(bits, new scala.util.Random(seed))))
        .flatMap(n => Gen.oneOf(n, -n - 1))
    )
  }

  private val scalar: Gen[CanonicalValue] = Gen.frequency(
    1 -> Gen.const(CNull),
    1 -> Gen.oneOf(True, False),
    4 -> integer.map(CanonicalGens.int),
    1 -> CanonicalGens.ratio.map(r => CanonicalValue.number(r).fixture),
    2 -> Gen.choose(0, 40).flatMap(n => Gen.listOfN(n, keyChar)).map(cs => txt(cs.mkString)),
    1 -> Gen.choose(0, 300).flatMap(n => Gen.listOfN(n, Gen.choose(Byte.MinValue, Byte.MaxValue))).map(bs => CBytes(ByteVector(bs)))
  )

  /** A container's size: mostly a few, sometimes past 16 (the keys sorted by insertion) and 32 (the elements read by index). */
  private val size: Gen[Int] = Gen.frequency(8 -> Gen.choose(0, 4), 1 -> Gen.choose(15, 40))

  /** A tree: no part shared. */
  private def value(depth: Int): Gen[CanonicalValue] =
    if (depth <= 0) scalar
    else
      Gen.frequency(
        3 -> scalar,
        1 -> size.flatMap(Gen.listOfN(_, value(depth - 1))).map(vs => arr(vs.toVector)),
        1 -> size.flatMap(Gen.listOfN(_, Gen.zip(key, value(depth - 1)))).map(kvs => obj(kvs.toMap))
      )

  /**
   * A value with shared parts: each of up to 10 levels holds the one below twice, in an array or in a map out of
   * encoded-key order, so it is written up to 1024 times.
   */
  private val shared: Gen[CanonicalValue] =
    for {
      leaf   <- value(1)
      levels <- Gen.choose(1, 10)
      shapes <- Gen.listOfN(levels, Gen.zip(Gen.choose(0, 2), scalar))
    } yield
      shapes.foldLeft(leaf) {
        case (x, (0, _)) => arr(Vector(x, x))
        case (x, (1, s)) => arr(Vector(x, s, x))
        case (x, (_, s)) => obj(List("aa" -> x, "b" -> x, "c" -> s))
      }

  /**
   * A value as deep as a value may be, or up to 11 levels less: a small one under a path of arrays and maps, each alone
   * or with siblings before and after it.
   */
  private val deep: Gen[CanonicalValue] =
    for {
      leaf <- value(1)
      n    <- Gen.choose(CanonicalValue.MaxDepth - 11, CanonicalValue.MaxDepth - 1)
      path <- Gen.listOfN(n, Gen.zip(Gen.choose(0, 3), key, scalar))
    } yield
      path.foldLeft(leaf) {
        case (v, (0, _, _)) => arr(Vector(v))
        case (v, (1, _, s)) => arr(Vector(s, v, s))
        case (v, (2, k, _)) => obj(List(k -> v))
        case (v, (_, k, s)) => obj(List(k -> v, (k + "x") -> s, (k + "xx") -> s))
      }

  /** A window, or a first array: of every length past a head's, and the hash's own. */
  private val window: Gen[Int] = Gen.frequency(8 -> Gen.choose(1, 20), 1 -> Gen.oneOf(511, Hasher.Window, 513))

  /**
   * `v`'s encoding, kept, decodes to `v`; absorbed through `window`, it is the same bytes, a full window at a time, and
   * hashes as they do; counted, it is their length; kept from a first array of `first` bytes, it is the same bytes.
   */
  private def modes(v: CanonicalValue, window: Int, first: Int): Expectations = {
    val bytes = CanonicalGens.encoded(v)
    expect
      .same(Right(v), Cbor.decode(bytes))
      .and(expect.same(Absorbed.expected(bytes, window), Absorbed.encoding(v, window)))
      .and(expect.same(Hasher.sha256.digest(bytes), Hasher.sha256.digestOf(Cbor.source(v).fixture)))
      .and(expect.same(bytes.size, Cbor.encodedLength(v)))
      .and(expect.same(Right(bytes.size), Cbor.encodedLengthWithin(v, Cbor.MaxEncodedBytes)))
      .and(expect.same(bytes, Cbor.filled(Filling.kept(first.toLong), v).ended))
  }

  test("trees of every kind of node: kept, they decode back; absorbed and counted, they are the kept bytes") {
    forall(Gen.zip(value(3), window, window)) { case (v, w, first) => modes(v, w, first) }
  }

  test("values with shared parts, written once for each time they are held") {
    forall(Gen.zip(shared, window, window)) { case (v, w, first) => modes(v, w, first) }
  }

  test("values as deep as a value may be") {
    forall(Gen.zip(deep, window, window)) {
      case (v, w, first) =>
        expect(v.depth >= CanonicalValue.MaxDepth - 11 && v.depth <= CanonicalValue.MaxDepth, s"depth ${v.depth}").and(modes(v, w, first))
    }
  }

  test("a map of many keys, in no order, is written in the order of its encoded keys") {
    forall(Gen.zip(Gen.choose(0, 300).flatMap(Gen.listOfN(_, key)), window, window)) {
      case (keys, w, first) => modes(obj(keys.zipWithIndex.map { case (k, i) => k -> CInt(i.toLong) }.toMap), w, first)
    }
  }

  /** `modes` through every window and first array from 1 to 20 bytes, and the hash's window either side. */
  private def everyEdge(v: CanonicalValue): Expectations =
    ((1 to 20) ++ List(511, Hasher.Window, 513)).foldLeft(success)((acc, w) => acc.and(modes(v, w, w)))

  pureTest("heads of every width, UTF-8 of every length and byte strings past a window, across every edge") {
    val widths = List(0L, 23L, 24L, 255L, 256L, 65535L, 65536L, (1L << 32) - 1, 1L << 32, Long.MaxValue).map(BigInt(_))
    val integers = widths.flatMap(n => List(n, -n - 1)) ++ List(BigInt(1) << 64, -(BigInt(1) << 64) - 1, (BigInt(1) << 200) + 1)
    val values = List(
      arr(integers.map(CanonicalGens.int).toVector),
      CanonicalValue.number(Ratio.of(-(BigInt(1) << 70), 3).fixture).fixture,
      txt("aé中😀b😀😀ࠀ߿"),
      arr(Vector(23, 24, 255, 256).flatMap(n => Vector(txt("é" * (n / 2)), CBytes(ByteVector.fill(n.toLong)(n))))),
      CBytes(ByteVector((0 until 1100).map(_.toByte))),
      obj(List("aa" -> CInt(1L), "😀" -> CInt(2L), "a" -> CInt(3L), "b" -> txt("😀")))
    )
    values.foldLeft(success)((acc, v) => acc.and(everyEdge(v)))
  }

  pureTest("maps whose own order is not the encoded keys': by length, by code point, and both, few and many keys") {
    // "a" and "😀" are 4 UTF-8 bytes each: a map orders the surrogate first, code-point order the other way
    val surrogate = List("a" -> CInt(1), "😀" -> CInt(2))
    val byLength = List("aa" -> CInt(1), "b" -> CInt(2))
    // lengths of each width the radix sort takes a pass for (under 2^8, 2^16 and 2^24 bytes), in a map's order before
    // twenty shorter keys: past the keys sorted by insertion
    val passes = List(1, 255, 256, 65535, 65536, 70000).map(n => ("a" * n) -> CInt(n.toLong)) ++
      (0 until 20).map(i => s"b$i" -> CInt(i.toLong))
    val many = (0 until 1000).map(i => ("k" * (1 + i % 7)) + i.toString -> CInt(i.toLong))
    val mixed = (0 until 40).map(i => (if (i % 2 == 0) "" else "😀") + ("x" * (i % 5)) + i.toString -> CInt(i.toLong))
    List(surrogate, byLength, surrogate ++ byLength, passes, many, mixed)
      .map(obj)
      .foldLeft(success)((acc, m) => acc.and(modes(m, 7, 3)).and(modes(m, Hasher.Window, 1)))
  }

  pureTest("arrays of every length around the one read by index, and nested maps that each need sorting") {
    val arrays = List(0, 1, 31, 32, 33, 64, 1025).map(n => arr(Vector.tabulate(n)(i => CInt(i.toLong))))
    // every level's map is out of order, and holds the level below under its first key
    val nested = (1 to 60).foldLeft[CanonicalValue](CNull)((v, _) => obj(List("aa" -> v, "b" -> CInt(1))))
    (nested :: arrays).foldLeft(success)((acc, v) => acc.and(modes(v, 5, 2)).and(modes(v, Hasher.Window, 1)))
  }

  pureTest("encodings that outgrow the array sized by the weight: heads and numbers written across its end") {
    val wide = BigInt(2).pow(4096) - 1
    val rational = CanonicalValue.number(Ratio.of(wide, wide - 1).fixture).fixture
    val values = List(
      arr(Vector.fill(1000)(CInt(Long.MaxValue))),
      arr(Vector.fill(8)(rational)),
      arr(Vector.tabulate(300)(i => CanonicalGens.int((BigInt(1) << (64 + i)) + i))),
      obj((0 until 200).map(i => ("k" * (i % 3 + 1)) + i -> CanonicalGens.int(-(BigInt(1) << (100 + i)))))
    )
    values.foldLeft(success) { (acc, v) =>
      val bytes = CanonicalGens.encoded(v)
      acc
        .and(expect(bytes.size > v.weight + Filling.Slack, s"${bytes.size} bytes for weight ${v.weight}"))
        .and(modes(v, Hasher.Window, (v.weight + Filling.Slack).toInt))
        .and(expect.same(Right(bytes), Cbor.encodeWithin(v, bytes.size)))
    }
  }
}
