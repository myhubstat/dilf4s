package xyz.kd5ujc.dilf4s.internal

import java.math.BigInteger

import scala.jdk.CollectionConverters._

import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.dilf4s.{Result, Value}
import xyz.kd5ujc.numerics.Ratio

import org.scalacheck.Gen
import scodec.bits.ByteVector
import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

/**
 * `Value.equals` is the reference's `CanonicalValue.same` and `hashCode` the hash it matches: on generated values, each
 * built through the public API from a reference value, equality is the reference's derived equality, a value equals a
 * copy built separately (same, never identical), and equal values hash alike. Heavy values with shared parts compare
 * from their cached weight when it differs, and from their shared parts when they hold the same ones.
 */
object ValueEqualitySuite extends SimpleIOSuite with Checkers {

  /** A refusal where a test's value is valid: its typed error kept. */
  final case class Unexpected[E](error: E) extends RuntimeException

  private def ok[T](r: Result[T, ?]): T = r match {
    case o: Result.Ok[T, ?]  => o.value()
    case e: Result.Err[?, ?] => throw Unexpected(e.error())
  }

  private def ref[A](e: Either[?, A]): A = e.fold(err => throw Unexpected(err), identity)

  private val key: Gen[String] = Gen.oneOf("", "a", "b", "ab", "é")

  private val leaf: Gen[CanonicalValue] = Gen.oneOf(
    Gen.const(CNull),
    Gen.oneOf(true, false).map(CBool(_)),
    Gen.choose(-3L, 3L).map(CInt(_)),
    Gen.oneOf(BigInt(1) << 70, -(BigInt(1) << 70)).map(n => ref(CanonicalValue.int(n))),
    Gen.oneOf((1, 2), (-1, 3), (5, 4), (4, 2)).map { case (n, d) => ref(Ratio.of(BigInt(n), BigInt(d)).flatMap(CanonicalValue.number)) },
    key.map(k => ref(CanonicalValue.text(k))),
    Gen.oneOf(ByteVector.empty, ByteVector(0), ByteVector(0, 1)).map(CBytes(_))
  )

  private def value(depth: Int): Gen[CanonicalValue] =
    if (depth <= 0) leaf
    else
      Gen.frequency(
        2 -> leaf,
        1 -> Gen.choose(0, 3).flatMap(Gen.listOfN(_, value(depth - 1))).map(vs => ref(CanonicalValue.array(vs.toVector))),
        1 -> Gen.choose(0, 3).flatMap(Gen.listOfN(_, Gen.zip(key, value(depth - 1)))).map(es => ref(CanonicalValue.map(es.toMap.toList)))
      )

  private val values: Gen[CanonicalValue] = Gen.choose(0, 3).flatMap(value)

  /** `v` built afresh through the public API, sharing nothing with `v` or with another build of it. */
  private def built(v: CanonicalValue): Value = v match {
    case CNull        => Value.nul()
    case CBool(b)     => Value.bool(b)
    case CInt(n)      => ok(Value.integer(new BigInteger(n.toString)))
    case CRational(r) => ok(Value.number(new BigInteger(r.numerator.toString), new BigInteger(r.denominator.toString)))
    case CText(s)     => ok(Value.text(new String(s.toCharArray)))
    case CBytes(b)    => ok(Value.bytes(b.toArray))
    case CArray(vs)   => ok(Value.array(vs.map(built).asJava))
    case CMap(es)     => ok(Value.map(es.iterator.map { case (k, x) => k -> built(x) }.toMap.asJava))
  }

  implicit private val showPair: cats.Show[(CanonicalValue, CanonicalValue)] = cats.Show.fromToString

  test("equals is the reference's equality, a separate build of a value equals it, and equal values hash alike") {
    forall(Gen.zip(values, values)) {
      case (x, y) =>
        val (a, b, again) = (built(x), built(y), built(x))
        expect
          .same(x == y, a.equals(b))
          .and(expect.same(a.equals(b), b.equals(a)))
          .and(expect.same(x == y, Values.same(x, y)))
          .and(expect(!a.equals(b) || a.hashCode == b.hashCode, s"equal values hash alike: $x, $y"))
          // null is one instance; every other build is a value of its own
          .and(expect(x == CNull || !(again eq a), s"a separate build of $x is another value"))
          .and(expect(a.equals(again) && again.equals(a), s"a separate build of $x equals it"))
          .and(expect.same(a.hashCode, again.hashCode))
          .and(expect(!a.equals(null), "null is no value"))
    }
  }

  pureTest("values with shared parts: a different weight is unequal at once, the same parts are equal without walking them") {
    // [x, x] nested 60 deep over a leaf: 2^60 leaves in 61 values, past what any walk of them would finish
    def doubled(): Value =
      (1 to 60).foldLeft(ok(Value.text("z")): Value)((x, _) => ok(Value.array(java.util.List.of(x, x))))
    val (one, two) = (ok(Value.text("a")), ok(Value.text("ab")))
    // two builds of the heavy part, equal and sharing nothing, then a last element of another weight: the derived
    // equality walks the heavy parts first, which never ends; the cached weights differ
    val (heavy, again) = (doubled(), doubled())
    val first = ok(Value.array(java.util.List.of(heavy, one)))
    val second = ok(Value.array(java.util.List.of(again, two)))
    // the same heavy part, under two separately built tops
    val (left, right) = (ok(Value.array(java.util.List.of(heavy, one))), ok(Value.array(java.util.List.of(heavy, one))))
    expect(first.weight != second.weight, s"the weights differ: ${first.weight}, ${second.weight}")
      .and(expect(!first.equals(second) && !second.equals(first), "a different weight, from the cached fields"))
      .and(expect(left.equals(right) && !(left eq right), "the same heavy part, compared by identity"))
      .and(expect(!left.equals(ok(Value.array(java.util.List.of(heavy, two)))), "and then the part after it"))
  }
}
