package xyz.kd5ujc.core.canonical

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.hash.{Digest, Hasher, Sha256}
import xyz.kd5ujc.numerics.Ratio
import xyz.kd5ujc.test.fixture
import xyz.kd5ujc.test.stack.StackProbe

import weaver.SimpleIOSuite

/**
 * `Cbor`'s one walk takes two to five frames a level, which the depth bound keeps within half a normal stack before
 * anything has compiled, in each of its modes: values as deep as a value may be, through every way the walk enters a
 * container (an array read by index and one read by its iterator; maps of one and two entries; maps of three in
 * encoded-key order, out of it by length, and with a surrogate and a unit in U+E000..U+FFFF, whose UTF-16 order is not
 * their code points'), are kept (`encodeWithin`), absorbed into a hash (`Hasher.digestOf` of `Cbor.source`) and
 * counted (`encodedLength`) on the probe's stack; the kept bytes decode back to the value, and the digest and the count
 * are theirs. A level more is refused when the value is built. Every container on the path down holds exactly the
 * entries its way names: a map drops a null value, so none is used.
 */
object EncodeWithinStackSuite extends SimpleIOSuite {

  private def arr(vs:  Vector[CanonicalValue]): CanonicalValue = CanonicalValue.array(vs).fixture
  private def obj(kvs: List[(String, CanonicalValue)]): CanonicalValue = CanonicalValue.map(kvs).fixture

  private val wide: CanonicalValue = CanonicalValue.number(Ratio.of(BigInt(1) << 100, 3).fixture).fixture

  /** Each way into a container, around the value below it. */
  private val levels: List[(String, CanonicalValue => CanonicalValue)] = List(
    "arrays of one element"                   -> (v => arr(Vector(v))),
    "arrays of 40 elements, the deepest last" -> (v => arr(Vector.fill(39)(CInt(7L)) :+ v)),
    "maps of one entry"                       -> (v => obj(List("k" -> v))),
    "maps of two entries out of order"        -> (v => obj(List("aa" -> v, "b" -> wide))),
    "maps of three entries in order"          -> (v => obj(List("a" -> CInt(0L), "b" -> v, "c" -> True))),
    "maps of three entries out of order"      -> (v => obj(List("aa" -> v, "b" -> wide, "c" -> CInt(-1L)))),
    "arrays of two and maps of three entries, a surrogate meeting U+E000, in turn" -> (v =>
      if (v.depth % 2 == 0) arr(Vector(v, wide)) else obj(List("\ud83d\ude00" -> v, "\ue000a" -> CInt(0L), "b" -> CInt(1L)))
    )
  )

  /** How many children each container on the path down holds, from the top, for each way in `levels`, in its order. */
  private val counts: List[List[Int]] = List(1, 40, 1, 2, 3, 3).map(List.fill(CanonicalValue.MaxDepth)(_)) :+
    List.tabulate(CanonicalValue.MaxDepth)(i => if (i % 2 == 0) 3 else 2)

  /** The number of children of each container from `v` down to its deepest scalar, after those in `above`. */
  @tailrec
  private def countsDown(v: CanonicalValue, above: List[Int]): List[Int] = {
    val children = v match {
      case CArray(vs) => vs
      case CMap(es)   => es.values
      case _          => Vector.empty
    }
    children.find(_.depth == v.depth - 1) match {
      case Some(deepest) => countsDown(deepest, children.size :: above)
      case None          => above.reverse
    }
  }

  /** `levels` containers of one way around a byte string. */
  private def nested(level: CanonicalValue => CanonicalValue, levels: Int): CanonicalValue =
    (1 to levels).foldLeft[CanonicalValue](CBytes(scodec.bits.ByteVector(1, 2, 3)))((v, _) => level(v))

  /** What each mode gives for a value at the bound: its bytes kept, its digest absorbed, and its length counted. */
  final private case class Modes(kept: Either[Cbor.TooLarge, FlatBytes], absorbed: Either[Cbor.TooLarge, Digest[Sha256]], counted: Long)

  test("a value as deep as the bound is kept, absorbed and counted on half a normal stack through every way into a container") {
    val deepest = levels.map { case (name, level) => (name, nested(level, CanonicalValue.MaxDepth)) }
    StackProbe.fits("the bound")(deepest.map {
      case (name, v) =>
        (name, Modes(Cbor.encodeWithin(v, Cbor.MaxEncodedBytes), Cbor.source(v).map(Hasher.sha256.digestOf), Cbor.encodedLength(v)))
    }) { written =>
      val found = written.map {
        case (name, m) =>
          val bytes = m.kept.fixture
          (name, Cbor.decode(bytes), m.absorbed, m.counted)
      }
      val expected = deepest.zip(written).map {
        case ((name, v), (_, m)) =>
          val bytes = m.kept.fixture
          (
            name,
            Right(v): Either[CanonicalError, CanonicalValue],
            Right(Hasher.sha256.digest(bytes)): Either[Cbor.TooLarge, Digest[Sha256]],
            bytes.size
          )
      }
      expect
        .same(expected, found)
        .and(expect.same(List.fill(levels.size)(CanonicalValue.MaxDepth), deepest.map(_._2.depth)))
        .and(expect.same(levels.map(_._1).zip(counts), deepest.map { case (name, v) => (name, countsDown(v, Nil)) }))
    }
  }

  // a value built past the bound would be too deep to render, so only its depth is compared
  pureTest("a level more is refused when the value is built") {
    val refused = levels.map { case (name, _) => (name, Left(CanonicalError.DepthExceeded(CanonicalValue.MaxDepth))) }
    val built = levels.map {
      case (name, level) =>
        val atBound = nested(level, CanonicalValue.MaxDepth)
        val past: Either[CanonicalError, CanonicalValue] = atBound match {
          case CArray(_) => CanonicalValue.array(Vector(atBound))
          case _         => CanonicalValue.map(List("k" -> atBound))
        }
        (name, past.map(_.depth))
    }
    expect.same(refused, built)
  }
}
