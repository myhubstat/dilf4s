package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.hash.Hasher
import xyz.kd5ujc.test.fixture

import scodec.bits.ByteVector
import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

/** `Cbor.encodeWithin` and `Cbor.encode` at their limits (docs/specs/conformance.md §4). */
object EncodeWithinSuite extends SimpleIOSuite with Checkers {

  private def txt(s:  String): CanonicalValue = CanonicalValue.text(s).fixture
  private def arr(vs: CanonicalValue*): CanonicalValue = CanonicalValue.array(vs.toVector).fixture

  /** `[x, x]` nested `k` deep over `leaf`: weight about `2^k`, a few hundred bytes in memory. */
  private def doubled(leaf: CanonicalValue, k: Int): CanonicalValue = (1 to k).foldLeft(leaf)((x, _) => arr(x, x))

  /**
   * What a hash would absorb of `v` within `maxBytes`: nothing unless the whole encoding fits (no source exists to
   * absorb), and otherwise every byte, in windows of the hash's.
   */
  private def absorbed(v: CanonicalValue, maxBytes: Long): Either[Cbor.TooLarge, Absorbed] =
    Cbor.sourceWithin(v, maxBytes).map(Absorbed.of(_, Hasher.Window))

  /** The byte 0x01, then `v`'s encoding, the two within `maxBytes` (a value commitment's, merkle.md §2). */
  private def tagged(v: CanonicalValue, maxBytes: Long): Either[Cbor.TooLarge, ByteVector] = Cbor.encodeAfter(0x01, v, maxBytes)

  // every kind of node, a text past ASCII, a wide integer and a rational, a map with keys to sort
  private val sample: CanonicalValue = arr(
    CNull,
    True,
    CanonicalGens.int(BigInt(2).pow(70)),
    CanonicalValue
      .number(xyz.kd5ujc.numerics.Ratio.of(BigInt(-7), BigInt(3)).fixture)
      .fixture,
    txt("é😀\u0000"),
    CBytes(ByteVector.fill(300)(7)),
    CanonicalValue.map(List("bb" -> CInt(1), "a" -> txt("x"))).fixture
  )

  pureTest("an encoding of exactly the limit is written; one byte under it is TooLarge with the limit") {
    val bytes = CanonicalGens.encoded(sample)
    expect
      .same(Right(bytes), Cbor.encodeWithin(sample, bytes.size))
      .and(expect.same(Left(Cbor.TooLarge((bytes.size - 1).toInt)), Cbor.encodeWithin(sample, bytes.size - 1)))
      .and(expect.same(Right(bytes.size), Cbor.encodedLengthWithin(sample, bytes.size)))
      .and(expect.same(Left(Cbor.TooLarge((bytes.size - 1).toInt)), Cbor.encodedLengthWithin(sample, bytes.size - 1)))
  }

  pureTest("a limit is applied from 0 to the ceiling: a negative one is 0, and none is above MaxEncodedBytes") {
    expect
      .same(Left(Cbor.TooLarge(0)), Cbor.encodeWithin(CNull, -1L))
      .and(expect.same(Left(Cbor.TooLarge(0)), Cbor.encodeWithin(CNull, 0L)))
      .and(expect.same(Right(ByteVector(0xf6)), Cbor.encodeWithin(CNull, Long.MaxValue)))
      .and(expect.same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), Cbor.encodeWithin(doubled(CNull, 62), Long.MaxValue)))
  }

  pureTest("the ceiling is the JVM's largest array, 2^31 - 9 bytes") {
    expect.same(Int.MaxValue.toLong - 8, Cbor.MaxEncodedBytes)
  }

  pureTest("encode refuses a value heavier than the ceiling as TooLarge, from its weight, before writing anything") {
    // weight 2^63 - 1 (saturated): encoding it would take longer than the universe has left, and the refusal is O(1)
    val heavy = doubled(txt("abc"), 70)
    expect
      .same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), Cbor.encode(heavy))
      .and(expect.same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), absorbed(heavy, Cbor.MaxEncodedBytes)))
      .and(expect.same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), tagged(heavy, Cbor.MaxEncodedBytes)))
      .and(expect.same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), Cbor.encodedLengthWithin(heavy, Long.MaxValue)))
  }

  pureTest("a refusal writes nothing, by weight or measured; an encoding within the limit is written once, whole") {
    // 2^32 - 1 weighs 1 and encodes to 5 bytes; a 1000-byte text weighs 1001 and encodes to 1003
    val wide = CInt((1L << 32) - 1)
    val long = txt("a" * 1000)
    val longBytes = CanonicalGens.encoded(long)
    expect
      .same(Left(Cbor.TooLarge(4)), absorbed(wide, 4L))
      .and(expect.same(Right(Absorbed(ByteVector(0x1a, 0xff, 0xff, 0xff, 0xff), Vector(5))), absorbed(wide, 5L)))
      .and(expect.same(Left(Cbor.TooLarge(1002)), absorbed(long, 1002L)))
      .and(expect.same(Left(Cbor.TooLarge(1000)), absorbed(long, 1000L)))
      .and(expect.same(Right(Absorbed(longBytes, Vector(512, 491))), absorbed(long, 1003L)))
      .and(expect.same(Left(Cbor.TooLarge(10)), absorbed(sample, 10L)))
      .and(expect.same(Left(Cbor.TooLarge(5)), tagged(wide, 5L)))
      .and(expect.same(Right(ByteVector(0x01, 0x1a, 0xff, 0xff, 0xff, 0xff)), tagged(wide, 6L)))
      .and(expect.same(Left(Cbor.TooLarge(1003)), tagged(long, 1003L)))
      .and(expect.same(Right(0x01.toByte +: longBytes), tagged(long, 1004L)))
  }

  pureTest("a host's lazy byte string of Long.MaxValue bytes weighs Long.MaxValue, and is refused before anything is written") {
    // its weight would wrap to Long.MinValue unsaturated, and pass every budget
    val lazyBytes = CBytes(ByteVector.low(Long.MaxValue))
    expect
      .same(Long.MaxValue, lazyBytes.weight)
      .and(expect.same(Left(Cbor.TooLarge(0)), Cbor.encodeWithin(lazyBytes, 0L)))
      .and(expect.same(Left(Cbor.TooLarge(0)), absorbed(lazyBytes, 0L)))
      .and(expect.same(Left(Cbor.TooLarge(0)), tagged(lazyBytes, 0L)))
      .and(expect.same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), Cbor.encode(lazyBytes)))
      .and(expect.same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), Cbor.encode(arr(CNull, lazyBytes))))
      .and(expect.same(Left(CanonicalJson.RenderError.TooLarge(100)), CanonicalJson.renderSurfaceWithin(lazyBytes, 100L)))
  }

  pureTest("a byte string past the limit is never appended, however short the rest") {
    val trailing = arr(CNull, CBytes(ByteVector.fill(1 << 20)(1)))
    val length = 7L + (1 << 20)
    expect
      .same(Left(Cbor.TooLarge(1000)), absorbed(trailing, 1000L))
      .and(expect.same(Left(Cbor.TooLarge(1000)), tagged(trailing, 1000L)))
      .and(expect.same(Left(Cbor.TooLarge((length - 1).toInt)), absorbed(trailing, length - 1)))
      .and(expect.same(Right(Vector.fill(2048)(512) :+ 7), absorbed(trailing, length).map(_.calls)))
      .and(expect.same(Left(Cbor.TooLarge(length.toInt)), tagged(trailing, length)))
      .and(expect.same(Right(1L + length), tagged(trailing, length + 1).map(_.size)))
  }

  pureTest("a prefix counts against the limit: it and the encoding are refused together, with the limit as applied") {
    // a lazy byte string whose encoding (a 5-byte head, then 2^31 - 14 bytes) is exactly the ceiling: it fits alone, but
    // not after a prefix, and is refused before anything is allocated
    val atCeiling = CBytes(ByteVector.low(Cbor.MaxEncodedBytes.toLong - 5))
    expect
      .same(Left(Cbor.TooLarge(0)), tagged(CNull, 0L))
      .and(expect.same(Left(Cbor.TooLarge(1)), tagged(CNull, 1L)))
      .and(expect.same(Right(ByteVector(0x01, 0xf6)), tagged(CNull, 2L)))
      .and(expect.same(Right(ByteVector(0x01, 0xf6)), tagged(CNull, Long.MaxValue)))
      .and(expect.same(Left(Cbor.TooLarge(0)), tagged(CNull, -1L)))
      .and(expect.same(Right(Cbor.MaxEncodedBytes.toLong), Cbor.encodedLengthWithin(atCeiling, Cbor.MaxEncodedBytes)))
      .and(expect.same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), tagged(atCeiling, Cbor.MaxEncodedBytes)))
      .and(expect.same(Left(Cbor.TooLarge(Cbor.MaxEncodedBytes)), tagged(atCeiling, Long.MaxValue)))
  }

  /**
   * Values whose encodings outgrow the first array `encodeWithin` writes into (the weight and a little more): 64-bit
   * integers weigh 1 and take 9 bytes, a rational of 4096-bit parts weighs 130 and takes over 1000, and a byte string
   * after them crosses into a later array. Each is written once into an array sized by its weight and once measured
   * first (a limit under 32 times the weight), into one of its exact length.
   */
  private val outgrowing: List[(String, CanonicalValue)] = {
    val wide = BigInt(2).pow(4096) - 1
    val rational = CanonicalValue.number(xyz.kd5ujc.numerics.Ratio.of(wide, wide - 1).fixture).fixture
    List(
      "1000 64-bit integers"         -> arr(Vector.fill(1000)(CInt(Long.MaxValue))*),
      "rationals of 4096-bit parts"  -> arr(Vector.fill(8)(rational)*),
      "integers, then a byte string" -> arr(CInt(Long.MinValue), CInt(Long.MaxValue), CBytes(ByteVector.fill(5000)(9)))
    )
  }

  /** `v`'s encoding, as `encode` keeps it, decodes to `v` (the decoder accepts only the canonical encoding). */
  private def roundTrip(name: String, v: CanonicalValue): (FlatBytes, weaver.Expectations) = {
    val bytes = CanonicalGens.encoded(v)
    (bytes, expect(Cbor.decode(bytes) == Right(v), s"$name: decodes to the value"))
  }

  pureTest("encodeWithin writes past its first array, and into an exact one when measured first, the same bytes") {
    outgrowing.foldLeft(success) {
      case (acc, (name, v)) =>
        val (bytes, decoded) = roundTrip(name, v)
        acc
          .and(decoded)
          .and(expect(bytes.size > v.weight + Filling.Slack, s"$name: ${bytes.size} bytes for weight ${v.weight}"))
          .and(expect(v.weight > bytes.size / Cbor.EncodingPerWeight, s"$name: measured at a limit of its own length"))
          .and(expect(Cbor.encodeWithin(v, bytes.size) == Right(bytes), s"$name: measured first"))
          .and(expect(Cbor.encodeWithin(v, bytes.size - 1) == Left(Cbor.TooLarge((bytes.size - 1).toInt)), s"$name: a byte under it"))
          .and(expect(Cbor.encodedLength(v) == bytes.size, s"$name: its length"))
    }
  }

  pureTest("nested arrays and maps, as deep as a value may be, decode back, and hash and count as their bytes") {
    // a container's last child is entered in its place, and one with children after it is kept above them (the
    // first level is a one-element array, so the empty array and map beside a deeper child never set the depth)
    val deep = (1 to CanonicalValue.MaxDepth).foldLeft[CanonicalValue](CInt(-1)) { (v, i) =>
      (i + 1) % 3 match {
        case 0 => CanonicalValue.map(List("k" -> v, "kk" -> EmptyMap)).fixture
        case 1 => arr(v, EmptyArray, EmptyMap)
        case _ => arr(v)
      }
    }
    val (bytes, decoded) = roundTrip("deep", deep)
    expect
      .same(CanonicalValue.MaxDepth, deep.depth)
      .and(decoded)
      .and(expect.same(Hasher.sha256.digest(bytes), Hasher.sha256.digestOf(Cbor.source(deep).fixture)))
      .and(expect.same(bytes.size, Cbor.encodedLength(deep)))
  }

  pureTest("the length of containers of every number per level, and of uneven depths, is the encoding's") {
    // around one group's size and past it, as arrays and as maps, and a wide level of uneven depths
    val shared = CanonicalValue.map((1 to 20).map(k => s"k$k" -> arr(CInt(k.toLong), EmptyMap))).fixture
    val wide = arr(Vector.fill(1 << 16)(arr(CInt(0)))*)
    def deep(i: Int): CanonicalValue =
      (0 until i % 7).foldLeft[CanonicalValue](txt("x" * i)) { (v, d) =>
        if (d % 2 == 0) arr(v, CInt(i.toLong)) else CanonicalValue.map(List(s"k$d" -> v, "n" -> CNull)).fixture
      }
    val shapes = List(1, 15, 16, 17, 32, 33, 257).flatMap { n =>
      List(
        s"$n arrays of arrays" -> arr(Vector.fill(n)(arr(arr(CInt(1)), EmptyArray))*),
        s"$n maps of arrays"   -> CanonicalValue.map((1 to n).map(k => s"k$k" -> arr(arr(CBool(true))))).fixture
      )
    } ++ List(
      "1000 values of uneven depths"                     -> arr((0 until 1000).map(deep)*),
      "one map of 20 arrays, 100 times"                  -> arr(Vector.fill(100)(shared)*),
      "one array of 65,536 one-element arrays, 16 times" -> arr(Vector.fill(16)(wide)*)
    )
    shapes.foldLeft(success) {
      case (acc, (name, v)) =>
        val (bytes, decoded) = roundTrip(name, v)
        acc.and(decoded).and(expect(Cbor.encodedLength(v) == bytes.size, s"$name: ${Cbor.encodedLength(v)} counted, ${bytes.size} kept"))
    }
  }

  test("for generated values, sized by weight or measured, encodeWithin writes the bytes that decode back") {
    forall(CanonicalGens.value(4)) { v =>
      val bytes = CanonicalGens.encoded(v)
      expect
        .same(Right(v), Cbor.decode(bytes))
        .and(expect.same(Right(bytes), Cbor.encodeWithin(v, bytes.size)))
        .and(expect.same(Left(Cbor.TooLarge((bytes.size - 1).toInt)), Cbor.encodeWithin(v, bytes.size - 1)))
        .and(expect.same(bytes.size, Cbor.encodedLength(v)))
    }
  }

  /** Single bytes, a byte string spanning several arrays or windows, an empty one, and a byte: written in each mode. */
  private def writes[R]: List[Filling[R] => Filling[R]] = {
    val first = ByteVector.fill(10)(1)
    val spanning = ByteVector((0 until 300).map(_.toByte)*)
    List[Filling[R] => Filling[R]](
      s => first.foldLeft(s)((f, b) => f.byte(b & 0xff)),
      s => Filling.bytes(s, FlatBytes(spanning), 0L),
      s => Filling.bytes(s, FlatBytes(ByteVector.empty), 0L),
      s => Filling.array(s, Array[Byte](7, 8, 9), 0),
      s => s.byte(0xab)
    )
  }

  private val writtenBytes: ByteVector =
    ByteVector.fill(10)(1) ++ ByteVector((0 until 300).map(_.toByte)*) ++ ByteVector(7, 8, 9, 0xab)

  pureTest("Filling keeps every byte across its arrays, and absorbs each through full windows") {
    val kept = writes[FlatBytes].foldLeft(Filling.kept(1L))((s, w) => w(s)).ended
    val exact = Filling.bytes(Filling.kept(4L), FlatBytes(ByteVector(1, 2, 3, 4)), 0L).ended
    val absorbed = List(1, 9, 64, 313, 314, 512).map { window =>
      window -> Absorbed.written(window)(s => writes[Unit].foldLeft(s)((f, w) => w(f)))
    }
    expect
      .same(writtenBytes, kept)
      .and(expect(FlatBytes.isFlat(kept), "joined into one array"))
      .and(expect.same(ByteVector(1, 2, 3, 4), exact))
      .and(expect.same(ByteVector.empty, Filling.kept(1L).ended))
      .and(expect.same(absorbed.map { case (w, _) => w -> Absorbed.expected(writtenBytes, w) }, absorbed))
  }

  /** Every canonical encoding is at most `EncodingPerWeight` bytes per unit of weight, so a light value is never measured. */
  test("an encoding is at most EncodingPerWeight bytes per unit of its weight") {
    forall(CanonicalGens.value(3)) { v =>
      val length = CanonicalGens.encoded(v).size
      expect(length <= Cbor.EncodingPerWeight * v.weight, s"$length bytes for weight ${v.weight}")
    }
  }

  pureTest("the densest values are within EncodingPerWeight: the widest integer and rational, and short texts") {
    val widest = BigInt(2).pow(CanonicalValue.MaxIntegerBits) - 1
    val dense = List(
      "the widest integer"          -> CanonicalGens.int(widest),
      "the widest negative integer" -> CanonicalGens.int(-widest - 1),
      "a 65-bit integer"            -> CanonicalGens.int(BigInt(2).pow(64)),
      "a 64-bit integer"            -> CanonicalGens.int(BigInt(2).pow(64) - 1),
      "the widest rational" -> CanonicalValue
        .number(xyz.kd5ujc.numerics.Ratio.of(widest, widest - 1).fixture)
        .fixture,
      "2^32, a 9-byte head" -> CInt(1L << 32),
      "a 4-byte character"  -> txt("😀"),
      "an empty map"        -> EmptyMap
    )
    dense.foldLeft(success) {
      case (acc, (name, v)) =>
        val length = CanonicalGens.encoded(v).size
        acc.and(expect(length <= Cbor.EncodingPerWeight * v.weight, s"$name: $length bytes for weight ${v.weight}"))
    }
  }
}
