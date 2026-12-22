package xyz.kd5ujc.core.canonical

import java.nio.charset.StandardCharsets.UTF_8

import scala.collection.immutable.TreeMap

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

object CanonicalValueSuite extends SimpleIOSuite with Checkers {

  private def t(s: String): CText = CanonicalValue.text(s).fixture

  private def recount(v: CanonicalValue): Long = v match {
    case CNull | CBool(_) => 1L
    case CInt(i)          => 1L + i.bitLength / 64
    case CRational(r)     => 2L + r.numerator.bitLength / 64 + r.denominator.bitLength / 64
    case CText(s)         => 1L + s.getBytes(UTF_8).length
    case CBytes(b)        => 1L + b.size
    case CArray(vs)       => 1L + vs.map(recount).sum
    case CMap(m)          => 1L + m.toList.map { case (k, x) => 1L + k.getBytes(UTF_8).length + recount(x) }.sum
  }

  test("weight is nodes plus UTF-8 bytes, byte-string lengths and 64-bit limbs") {
    forall(CanonicalGens.value(3))(v => expect.same(recount(v), v.weight))
  }

  pureTest("textKeyed refuses a repeated key rather than counting it twice in the weight") {
    val one = CInt(1)
    val distinct = CanonicalValue.textKeyed(Vector(t("b") -> one, t("a") -> one, t("c") -> CNull))
    expect
      .same(CanonicalValue.map(List("a" -> one, "b" -> one)), distinct)
      .and(
        expect.same(
          Left(CanonicalError.DuplicateKey(Preview.of("b"))),
          CanonicalValue.textKeyed(Vector(t("b") -> one, t("a") -> one, t("b") -> True))
        )
      )
  }

  test("shapedMap is the map of its shape's keys to the values given in their order, whatever that order, nulls dropped") {
    val entries = for {
      prefix <- Gen.oneOf("", "p" * 300)
      n      <- Gen.choose(0, 12)
      kvs    <- Gen.listOfN(n, Gen.zip(CanonicalGens.text.map(prefix + _), CanonicalGens.value(2)))
      unique = kvs.toMap.toVector
      order <- Gen.listOfN(unique.size, Gen.long)
    } yield unique.zip(order).sortBy(_._2).map(_._1)
    forall(entries) { kvs =>
      val expected = CanonicalValue.map(kvs).fixture
      CanonicalValue.mapShape(kvs.map(kv => t(kv._1))).flatMap(CanonicalValue.shapedMap(_, kvs.map(_._2))) match {
        case Right(m) =>
          expect
            .same(expected, m)
            .and(expect.same(expected.weight, m.weight))
            .and(expect.same(expected.nodes, m.nodes))
            .and(expect.same(expected.depth, m.depth))
        case Left(e) => failure(s"refused: $e")
      }
    }
  }

  pureTest("shapedMap keeps UTF-16 order whatever order the values come in, and refuses a count or depth out of bounds") {
    // U+FFFF is before U+10000 by code point and after it by UTF-16 unit (a surrogate pair)
    val keys = Vector("\uFFFF", "\uD800\uDC00", "b", "a", "")
    val shape = CanonicalValue.mapShape(keys.map(t)).fixture
    val values = Vector[CanonicalValue](CInt(1), CInt(2), CNull, True, EmptyMap)
    val deep = (1 to MaxDepth).foldLeft[CanonicalValue](CNull)((v, _) => CanonicalValue.array(Vector(v)).fixture)
    val built = CanonicalValue.shapedMap(shape, values).fixture
    expect
      .same(Vector("", "a", "\uD800\uDC00", "\uFFFF"), built.entries.keys)
      .and(expect.same(CanonicalValue.map(keys.zip(values)), Right(built)))
      // the shape is the keys' alone: filled again, with other values, it gives another map
      .and(expect.same(CanonicalValue.map(keys.map(_ -> CInt(7))), CanonicalValue.shapedMap(shape, keys.map(_ => CInt(7)))))
      .and(expect.same(Right(EmptyMap), CanonicalValue.shapedMap(shape, keys.map(_ => CNull))))
      .and(
        expect.same(
          Left(CanonicalError.TypeMismatch(SchemaReason.ArrayLength(4L, 5, Some(5)))),
          CanonicalValue.shapedMap(shape, values.dropRight(1))
        )
      )
      .and(expect.same(MaxDepth, deep.depth))
      .and(expect.same(Left(CanonicalError.DepthExceeded(MaxDepth)), CanonicalValue.shapedMap(shape, values.updated(4, deep))))
      // a repeat is refused when the shape is built, before any value: the first repeat in the order given
      .and(
        expect.same(
          Left(CanonicalError.DuplicateKey(Preview.of("b"))),
          CanonicalValue.mapShape(Vector("c", "b", "a", "b", "c").map(t))
        )
      )
      .and(expect.same(Right(Vector.empty), CanonicalValue.mapShape(Vector.empty).map(_.keys)))
  }

  pureTest("shapedMap counts its values' depths as a map built afresh does: one entry for one depth, each otherwise") {
    def deep(d: Int) = (1 to d).foldLeft[CanonicalValue](CInt(1))((v, _) => CanonicalValue.array(Vector(v)).fixture)
    val keys = Vector("d", "c", "b", "a")
    val shape = CanonicalValue.mapShape(keys.map(t)).fixture
    def built(vs: Vector[CanonicalValue]) = CanonicalValue.shapedMap(shape, vs).fixture
    def fresh(vs: Vector[CanonicalValue]) = CanonicalValue.map(keys.zip(vs)).fixture
    def sizes(m:  CMap) = (m.childDepths, m.depth, m.weight, m.nodes)
    val fills = Vector(
      Vector(CInt(1), True, t("x"), CInt(2)),
      Vector(deep(3), CInt(1), deep(1), deep(1)),
      Vector(CNull, CInt(1), CNull, True),
      Vector.fill(4)(CNull),
      Vector(deep(MaxDepth - 1), CNull, CInt(1), deep(2)),
      Vector(deep(2), deep(2), CNull, deep(2))
    )
    val (flat, mixed, holes, empty, deepest, even) =
      (built(fills(0)), built(fills(1)), built(fills(2)), built(fills(3)), built(fills(4)), built(fills(5)))
    fills
      .map(vs => expect.same(sizes(fresh(vs)), sizes(built(vs))))
      .reduce(_ and _)
      .and(expect.same((TreeMap(0 -> 4), 1), (flat.childDepths, flat.depth)))
      .and(expect.same((TreeMap(0 -> 1, 1 -> 2, 3 -> 1), 4), (mixed.childDepths, mixed.depth)))
      .and(expect.same((TreeMap(0 -> 2), 1, Vector("a", "c")), (holes.childDepths, holes.depth, holes.entries.keys)))
      .and(expect.same((TreeMap.empty[Int, Int], 1, EmptyMap), (empty.childDepths, empty.depth, empty)))
      .and(expect.same((TreeMap(0 -> 1, 2 -> 1, (MaxDepth - 1) -> 1), MaxDepth), (deepest.childDepths, deepest.depth)))
      .and(expect.same((TreeMap(2 -> 3), 3), (even.childDepths, even.depth)))
      // later changes read the counts: removing the deepest value leaves the next deepest
      .and(expect.same(2, CanonicalValue.removed(mixed, t("d")).depth))
      .and(
        expect.same(
          (TreeMap(0 -> 1, 2 -> 1), 3),
          (CanonicalValue.removed(deepest, t("d")).childDepths, CanonicalValue.removed(deepest, t("d")).depth)
        )
      )
      .and(expect.same(1, CanonicalValue.removed(CanonicalValue.removed(even, t("d")), t("c")).childDepths(2)))
  }

  pureTest("shapedMap saturates its weight and keeps its node count exact, as a map built afresh does") {
    val two = BigInt(2)
    // 2^61 - 1 nodes and weight 2^62 - 1: two of them saturate the map's weight, not its 2^62 + 1 nodes
    val big = (1 to 60).foldLeft[CanonicalValue](t("ab"))((v, _) => CanonicalValue.array(Vector(v, v)).fixture)
    val shape = CanonicalValue.mapShape(Vector(t("b"), t("a"))).fixture
    val both = CanonicalValue.shapedMap(shape, Vector(big, big)).fixture
    val fresh = CanonicalValue.map(List("a" -> big, "b" -> big)).fixture
    expect
      .same((two.pow(62) + 1, BigInt(Long.MaxValue)), (BigInt(both.nodes), BigInt(both.weight)))
      .and(expect.same((fresh.nodes, fresh.weight, fresh.childDepths), (both.nodes, both.weight, both.childDepths)))
      .and(expect.same(TreeMap(60 -> 2), both.childDepths))
  }

  pureTest("weight counts shared sub-values every time and saturates instead of overflowing") {
    val doubled = (1 to 80).foldLeft[CanonicalValue](CNull)((v, _) => CanonicalValue.array(Vector(v, v)).fixture)
    expect
      .same(Long.MaxValue, doubled.weight)
      .and(expect.same(4L, t("é😀").weight - 3L))
  }

  pureTest("weights match the Rust SDK's (lang/rust/core/tests/shared_value.rs), including bitLength on negative powers of two") {
    val two = BigInt(2)
    def rational(n: BigInt, d: BigInt) =
      CanonicalValue
        .number(xyz.kd5ujc.numerics.Ratio.of(n, d).fixture)
        .fixture
        .weight
    def leaf = CanonicalValue.map(List("pk" -> CBytes(scodec.bits.ByteVector.fill(33)(0)), "type" -> t("dlog"))).fixture
    expect
      .same(List(1L, 1L, 1L, 6L, 4L), List(CNull.weight, True.weight, t("").weight, t("é€").weight, bytesOf(3).weight))
      .and(
        expect.same(
          List(1L, 1L, 2L),
          List(CInt(0).weight, CanonicalGens.int(two.pow(63) - 1).weight, CanonicalGens.int(two.pow(63)).weight)
        )
      )
      .and(expect.same(List(1L, 2L), List(CanonicalGens.int(-two.pow(63)).weight, CanonicalGens.int(-two.pow(63) - 1).weight)))
      .and(expect.same(List(2L, 3L), List(CanonicalGens.int(-two.pow(127)).weight, CanonicalGens.int(-two.pow(127) - 1).weight)))
      .and(expect.same(List(2L, 3L, 3L), List(rational(1, 2), rational(two.pow(64), 3), rational(-1, -two.pow(64)))))
      .and(expect.same(48L, leaf.weight))
      .and(expect.same(5L, CanonicalValue.array(Vector(CNull, t("ab"))).fixture.weight))
      .and(expect.same(1L, CanonicalValue.map(List("é" -> CNull)).fixture.weight))
  }

  private def bytesOf(n: Int): CanonicalValue = CBytes(scodec.bits.ByteVector.fill(n.toLong)(1))

  test("updated, removed and merged agree with building the map from scratch") {
    val maps: Gen[CMap] = CanonicalGens.value(2).map {
      case m: CMap => m
      case other   => CanonicalValue.map(List("x" -> other)).fixture
    }
    forall(Gen.zip(maps.map(m => m: CanonicalValue), maps.map(m => m: CanonicalValue), CanonicalGens.text, CanonicalGens.value(1))) {
      case (m: CMap, n: CMap, k, v) =>
        val key = t(k)
        expect
          .same(CanonicalValue.map(m.entries.updated(k, v).toList), CanonicalValue.updated(m, key, v))
          .and(expect.same(CanonicalValue.map(m.entries.removed(k).toList), Right(CanonicalValue.removed(m, key))))
          .and(expect.same(CanonicalValue.map(m.entries.concat(n.entries).toList), Right(CanonicalValue.merged(Vector(m, n)))))
          // equality is on entries alone: check the cached depth and weight too
          .and(expect.same(shape(CanonicalValue.map(m.entries.updated(k, v).toList)), shape(CanonicalValue.updated(m, key, v))))
          .and(expect.same(shape(CanonicalValue.map(m.entries.removed(k).toList)), shape(Right(CanonicalValue.removed(m, key)))))
      case _ => failure("the generator only yields maps")
    }
  }

  private def shape[E](v: Either[E, CanonicalValue]): Either[E, (Int, Long)] = v.map(x => (x.depth, x.weight))

  test("a chain of updates and removals keeps depth and weight exact, including replacing the deepest value") {
    val deep = (1 to 6).foldLeft[CanonicalValue](CNull)((v, _) => CanonicalValue.array(Vector(v)).fixture)
    val values = Gen.oneOf(Gen.const(deep), Gen.const(CInt(1)), Gen.const(CNull), CanonicalGens.value(2))
    val step = Gen.zip(Gen.oneOf("a", "b", "c", "d"), values)
    forall(Gen.listOfN(30, step)) { steps =>
      val (_, checks) = steps.foldLeft((CanonicalValue.EmptyMap, success)) {
        case ((m, acc), (k, v)) =>
          val next = CanonicalValue.updated(m, t(k), v).fixture
          val fresh = CanonicalValue.map(next.entries.toList)
          (next, acc.and(expect.same(shape(fresh), shape(Right(next)))))
      }
      checks
    }
  }
}
