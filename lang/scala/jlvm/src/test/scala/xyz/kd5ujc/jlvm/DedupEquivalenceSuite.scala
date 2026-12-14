package xyz.kd5ujc.jlvm

import java.nio.ByteBuffer

import cats.Show

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalGens, CanonicalValue, Cbor}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.numerics.Ratio
import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import scodec.bits.ByteVector
import weaver.scalacheck.{CheckConfig, Checkers}
import weaver.{Expectations, SimpleIOSuite}

/**
 * `unique` and `intersect` give what they gave before their keys were written by the encoder's own walk and read in
 * place. A key's bytes are the old key's: its payload's length, its kind, and its payload, a number's or collection's
 * being its canonical encoding (`Cbor.encode`). The key and `Cbor.encode` are written by the same walk, so that payload
 * is also checked by the decoder, which accepts only a canonical encoding: it decodes, read back from the key, to the
 * value. The index finds the first bit two keys differ at, and counts the
 * bytes it reads doing so, as the byte-at-a-time comparison did. And the operations keep first occurrences, and test
 * membership, by structural equality, on nested values: shared and built apart, maps and arrays, with duplicates and
 * near-copies, as deep as a value may be.
 */
object DedupEquivalenceSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = CheckConfig.default.withMinimumSuccessful(2000)

  private def t(s:     String): CanonicalValue = CanonicalValue.text(s).fixture
  private def arr(vs:  Vector[CanonicalValue]): CanonicalValue = CanonicalValue.array(vs).fixture
  private def obj(kvs: Iterable[(String, CanonicalValue)]): CanonicalValue = CanonicalValue.map(kvs).fixture

  // ---- keys

  /** Every byte of a key, read one at a time. */
  private def bytesOf(k: RadixIndex.Key): Vector[Int] = (0L until k.length).map(k.byteAt).toVector

  private given Show[RadixIndex.Key] = Show.show(k => bytesOf(k).map(b => f"$b%02x").mkString)

  /** The key the index read before: the payload's length (8 bytes, big-endian), the kind, then the payload. */
  private def oldKey(v: CanonicalValue): Vector[Int] = {
    val (kind, payload) = v match {
      case CNull        => (0, Vector.empty[Int])
      case CBool(b)     => (1, Vector(if (b) 1 else 0))
      case CInt(_)      => (2, CanonicalGens.encoded(v).toArray.toVector.map(_ & 255))
      case CRational(_) => (3, CanonicalGens.encoded(v).toArray.toVector.map(_ & 255))
      case CText(s)     => (4, s.toVector.flatMap(c => Vector(c >>> 8, c & 255)))
      case CBytes(b)    => (5, b.toArray.toVector.map(_ & 255))
      case CArray(_)    => (6, CanonicalGens.encoded(v).toArray.toVector.map(_ & 255))
      case CMap(_)      => (7, CanonicalGens.encoded(v).toArray.toVector.map(_ & 255))
    }
    ByteBuffer.allocate(8).putLong(payload.size.toLong).array.toVector.map(_ & 255) ++ (kind +: payload)
  }

  /** The comparison the index made before: byte at a time, every byte of both up to the first that differs. */
  private def oldDiffering(a: RadixIndex.Key, b: RadixIndex.Key): (Option[Long], RadixIndex.Work) = {
    val end = math.min(a.length, b.length)
    @scala.annotation.tailrec
    def go(i: Long): (Option[Long], RadixIndex.Work) =
      if (i == end) (None, RadixIndex.Work(2L * i, 0L))
      else {
        val different = a.byteAt(i) ^ b.byteAt(i)
        if (different == 0) go(i + 1L)
        else (Some(i * 8L + Integer.numberOfLeadingZeros(different) - 24L), RadixIndex.Work(2L * (i + 1L), 0L))
      }
    go(0L)
  }

  // ---- values

  /** Code points either side of every UTF-8 width boundary and of the surrogate range. */
  private val char: Gen[String] =
    Gen.oneOf(
      "a",
      "b",
      "\u007f",
      "\u0080",
      "\u00e9",
      "\u07ff",
      "\u0800",
      "\ud7ff",
      "\ue000",
      "\uffff",
      "\ud800\udc00",
      "\ud83d\ude00",
      "\udbff\udfff"
    )

  private val text: Gen[String] = Gen.choose(0, 3).flatMap(n => Gen.listOfN(n, char).map(_.mkString))

  /** Few distinct scalars, so arrays repeat them, and some wide ones. */
  private val scalar: Gen[CanonicalValue] = Gen.frequency(
    1 -> Gen.const(CNull),
    1 -> Gen.oneOf(True, False),
    4 -> Gen.choose(-2L, 3L).map(CInt(_)),
    1 -> Gen.oneOf(BigInt(1) << 64, BigInt(1) << 4095, -(BigInt(1) << 200)).map(CanonicalGens.int),
    1 -> Gen.oneOf(Ratio.of(1, 2), Ratio.of(-7, 3), Ratio.of(BigInt(1) << 100, 3)).map(r => CanonicalValue.number(r.fixture).fixture),
    2 -> text.map(t),
    1 -> Gen.listOfN(2, Gen.oneOf[Byte](0, 1, -1)).map(bs => CBytes(ByteVector(bs)))
  )

  private def value(depth: Int): Gen[CanonicalValue] =
    if (depth <= 0) scalar
    else
      Gen.frequency(
        3 -> scalar,
        1 -> Gen.choose(0, 3).flatMap(Gen.listOfN(_, value(depth - 1))).map(vs => arr(vs.toVector)),
        1 -> Gen.choose(0, 4).flatMap(Gen.listOfN(_, Gen.zip(text, value(depth - 1)))).map(kvs => obj(kvs.toMap))
      )

  /** `v` built again from nothing it shares with `v`: every node, number, text and byte string a new object. */
  private def rebuilt(v: CanonicalValue): CanonicalValue = v match {
    case CArray(vs)   => arr(vs.map(rebuilt))
    case m: CMap      => obj(m.entries.iterator.map { case (k, x) => new String(k.toCharArray) -> rebuilt(x) }.toVector)
    case CInt(n)      => CanonicalGens.int(BigInt(n.toByteArray))
    case CRational(r) => CanonicalValue.number(Ratio.of(BigInt(r.numerator.toByteArray), BigInt(r.denominator.toByteArray)).fixture).fixture
    case CText(s)     => t(new String(s.toCharArray))
    case CBytes(b)    => CBytes(ByteVector(b.toArray))
    case other        => other
  }

  /** `v` with its last scalar replaced by `with`, if it has one: a near-copy, equal but for its last leaf. */
  private def lastReplaced(v: CanonicalValue, `with`: CanonicalValue): CanonicalValue = v match {
    case CArray(vs) if vs.nonEmpty => arr(vs.init :+ lastReplaced(vs.last, `with`))
    case m: CMap if m.entries.nonEmpty =>
      val entries = m.entries.toVector
      obj(entries.init :+ (entries.last._1 -> lastReplaced(entries.last._2, `with`)))
    case CArray(_) | CMap(_) => v
    case _                   => `with`
  }

  /** Arrays of values drawn from a few, each element the value itself, a copy built apart, or a near-copy. */
  private val elements: Gen[Vector[CanonicalValue]] =
    for {
      pool <- Gen.choose(1, 4).flatMap(Gen.listOfN(_, value(3)))
      n    <- Gen.choose(0, 8)
      vs <- Gen.listOfN(
        n,
        Gen.oneOf(pool).flatMap(v => Gen.frequency(3 -> Gen.const(v), 3 -> Gen.const(rebuilt(v)), 1 -> scalar.map(lastReplaced(v, _))))
      )
    } yield vs.toVector

  /** First occurrences by structural equality, the case classes' own. */
  private def firstOccurrences(vs: Vector[CanonicalValue]): Vector[CanonicalValue] =
    vs.foldLeft(Vector.empty[CanonicalValue])((kept, v) => if (kept.contains(v)) kept else kept :+ v)

  private def run(op: Op, args: CanonicalValue*): Either[JlvmError, CanonicalValue] =
    PureOps(op, args.toVector, Kernels.Default).getOrElse(
      Left(JlvmError.Malformed(MalformedReason.UnsupportedOperation(op, OperationForm.Strict)))
    )

  private def dedup(xs: Vector[CanonicalValue], ys: Vector[CanonicalValue]) = {
    val unique = firstOccurrences(xs)
    expect
      .same(Right(arr(unique)), run(Op.Unique, arr(xs)))
      .and(expect.same(Right(CBool(xs.forall(ys.contains))), run(Op.Intersect, arr(xs), arr(ys))))
      .and(expect.same(Right(CBool(ys.forall(xs.contains))), run(Op.Intersect, arr(ys), arr(xs))))
  }

  /** A number's or collection's payload, read back from its key past the length and the kind, decodes to `v`. */
  private def decodedPayload(v: CanonicalValue, key: Vector[Int]): Expectations =
    v match {
      case CInt(_) | CRational(_) | CArray(_) | CMap(_) =>
        expect.same(Right(v), Cbor.decode(ByteVector(key.drop(9).map(_.toByte))))
      case CNull | CBool(_) | CText(_) | CBytes(_) => success
    }

  test("a key's bytes are the old key's: its length, its kind, and the encoding of a number or collection") {
    forall(value(4)) { v =>
      val key = Values.sortKey(v).map(k => bytesOf(k.radix))
      expect.same(Right(oldKey(v)), key).and(key.fold(_ => success, decodedPayload(v, _)))
    }
  }

  /** Keys of one payload length and kind, of every payload, and the same payload with one byte or unit changed. */
  private val keyPair: Gen[(RadixIndex.Key, RadixIndex.Key)] = {
    def octets(kind: Int) =
      Gen.choose(0, 40).flatMap(n => Gen.listOfN(n, Gen.oneOf[Byte](0, 1, 2, -128, -1))).map(bs => (kind, bs.toArray))
    def changedByte(bs: Array[Byte]) =
      if (bs.isEmpty) Gen.const(bs)
      else Gen.zip(Gen.choose(0, bs.length - 1), Gen.oneOf[Byte](0, 1, 64, -128)).map((i, b) => bs.updated(i, b))
    val octetPairs = for {
      kind   <- Gen.oneOf(2, 3, 5, 6, 7)
      (_, a) <- octets(kind)
      b      <- Gen.frequency(2 -> Gen.const(a.clone), 3 -> changedByte(a), 1 -> octets(kind).map(_._2))
    } yield (RadixIndex.Key.octets(kind, a), RadixIndex.Key.octets(kind, b))
    val unitPairs = for {
      a <- Gen.choose(0, 12).flatMap(n => Gen.listOfN(n, char).map(_.mkString))
      b <- Gen.frequency(
        2 -> Gen.const(new String(a.toCharArray)),
        3 -> (if (a.isEmpty) Gen.const(a)
              else Gen.zip(Gen.choose(0, a.length - 1), Gen.oneOf('a', '\u0161', '\u0100', '\ud83d')).map((i, c) => a.updated(i, c))),
        1 -> Gen.choose(0, 12).flatMap(n => Gen.listOfN(n, char).map(_.mkString))
      )
    } yield (RadixIndex.Key.units(4, a), RadixIndex.Key.units(4, b))
    val small = Gen.oneOf(
      (RadixIndex.Key.empty(0), RadixIndex.Key.empty(0)),
      (RadixIndex.Key.empty(0), RadixIndex.Key.flag(1, false)),
      (RadixIndex.Key.flag(1, true), RadixIndex.Key.flag(1, false)),
      (RadixIndex.Key.flag(1, true), RadixIndex.Key.flag(1, true))
    )
    // one kind read two ways: payloads of one length and kind, one an array and one a text, compared a byte at a time
    val mixed = Gen.choose(0, 6).flatMap(n => Gen.listOfN(n, Gen.oneOf('a', '\u0161'))).map { cs =>
      val s = cs.mkString
      (RadixIndex.Key.units(4, s), RadixIndex.Key.octets(4, s.toArray.flatMap(c => Array((c >>> 8).toByte, c.toByte))))
    }
    Gen.frequency(4 -> octetPairs, 3 -> unitPairs, 1 -> small, 1 -> mixed)
  }

  test("the index finds the bit two keys first differ at, and reads as many bytes, as the byte-at-a-time comparison") {
    forall(keyPair) {
      case (a, b) =>
        expect.same(oldDiffering(a, b), RadixIndex.differing(a, b)).and(expect.same(oldDiffering(b, a), RadixIndex.differing(b, a)))
    }
  }

  test("unique keeps first occurrences and intersect tests membership, by structural equality") {
    forall(Gen.zip(elements, elements))((xs, ys) => dedup(xs, ys))
  }

  pureTest("shared and unshared trees, near-copies, maps out of encoded-key order, wide numbers, and the deepest values") {
    def doubled(leaf: CanonicalValue, k: Int): CanonicalValue = (1 to k).foldLeft(leaf)((x, _) => arr(Vector(x, x)))
    val x = doubled(CInt(1), 12)
    val apart = rebuilt(x)
    val near = lastReplaced(x, CInt(2))
    val maps = (1 to 10).foldLeft[CanonicalValue](CInt(1))((v, _) => obj(List("aa" -> v, "b" -> v)))
    val surrogates = obj(List("\ue000a" -> CInt(1), "\ud83d\ude00" -> CInt(2)))
    val wide = arr(Vector.fill(64)(CanonicalGens.int((BigInt(1) << 4095) + 1)))
    // as deep as an element of an argument may be: the argument array is one level more
    def nested(leaf: CanonicalValue): CanonicalValue =
      (1 until CanonicalValue.MaxDepth).foldLeft(leaf)((v, i) => if (i % 2 == 0) arr(Vector(v)) else obj(List("k" -> v)))
    val deep = nested(CInt(0))
    val deepNear = nested(CInt(1))
    val many = (0 until 100).map(i => obj((0 until 20).map(j => ("k" * (1 + (i + j) % 4)) + j -> CInt((i % 7).toLong))))
    List(
      Vector(x, apart, near, x),
      Vector(maps, rebuilt(maps), lastReplaced(maps, CInt(3))),
      Vector(surrogates, rebuilt(surrogates), obj(List("\ud83d\ude00" -> CInt(2), "\ue000a" -> CInt(1)))),
      Vector(wide, rebuilt(wide), lastReplaced(wide, CInt(0))),
      Vector(deep, rebuilt(deep), deepNear, deep),
      many.toVector
    ).foldLeft(success)((acc, xs) => acc.and(dedup(xs, xs.reverse)).and(dedup(xs, xs.take(1))))
  }
}
