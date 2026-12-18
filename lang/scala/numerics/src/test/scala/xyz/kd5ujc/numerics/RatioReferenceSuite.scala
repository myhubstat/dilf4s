package xyz.kd5ujc.numerics

import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import weaver.scalacheck.{CheckConfig, Checkers}
import weaver.{Expectations, SimpleIOSuite}

/**
 * Rounding, `*` and the gcd take shorter routes than their textbook forms: one division per rounding, a crosswise
 * reduction, Lehmer's gcd. Each must give exactly what the textbook form gives, at every width and sign.
 */
object RatioReferenceSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = CheckConfig.default.withMinimumSuccessful(1000)

  // ---- references: the forms the fast paths replace, on BigInt's own gcd and division

  private def floorRef(r: Ratio): BigInt = {
    val (n, d) = (r.numerator, r.denominator)
    if (n.signum < 0 && n % d != BigInt(0)) n / d - 1 else n / d
  }

  private def ceilRef(r: Ratio): BigInt = {
    val (n, d) = (r.numerator, r.denominator)
    if (n.signum > 0 && n % d != BigInt(0)) n / d + 1 else n / d
  }

  private def halfUpRef(r: Ratio): BigInt = (r.numerator.abs * 2 + r.denominator) / (r.denominator * 2) * r.numerator.signum

  private def halfEvenRef(r: Ratio): BigInt = {
    val lo = floorRef(r)
    val twiceFraction = (r.numerator - lo * r.denominator) * 2
    if (twiceFraction < r.denominator) lo
    else if (twiceFraction > r.denominator) lo + 1
    else if (lo % 2 == BigInt(0)) lo
    else lo + 1
  }

  /** The product's parts reduced by one gcd of the full products, as `*` reduced before the crosswise form. */
  private def productRef(a: Ratio, b: Ratio): (BigInt, BigInt) = {
    val (n, d) = (a.numerator * b.numerator, a.denominator * b.denominator)
    val g = n.gcd(d)
    (n / g, d / g)
  }

  // ---- generators

  private def jacobsthal(n: Int): BigInt = ((BigInt(1) << n) - (if (n % 2 == 0) 1 else -1)) / 3

  private val fibonacci: Vector[BigInt] =
    Iterator.iterate((BigInt(0), BigInt(1))) { case (a, b) => (b, a + b) }.map(_._1).takeWhile(_.bitLength <= 4200).toVector

  private val width: Gen[Int] = Gen.frequency(4 -> Gen.choose(0, 140), 3 -> Gen.choose(140, 1100), 3 -> Gen.choose(1100, 4200))

  private def natural(bits: Int): Gen[BigInt] = Gen.choose(BigInt(0), (BigInt(1) << bits) - 1)

  private val natural: Gen[BigInt] = width.flatMap(natural)

  private val positive: Gen[BigInt] = natural.map(_ + 1)

  private val signed: Gen[BigInt] = Gen.zip(natural, Gen.oneOf(1, -1)).map { case (n, s) => n * s }

  /** Pairs shaped to reach each branch of the gcd: Euclid-easy and Euclid-hard, equal, unit, zero, lopsided. */
  private val gcdPair: Gen[(BigInt, BigInt)] = Gen.oneOf(
    Gen.zip(signed, signed),
    Gen.zip(natural, natural, width.flatMap(natural)).map { case (x, y, g) => (x * g, y * g) },
    Gen.choose(1, 4200).map(n => (jacobsthal(n + 1), jacobsthal(n))),
    Gen.choose(1, fibonacci.size - 2).map(n => (fibonacci(n + 1), fibonacci(n))),
    Gen.zip(Gen.choose(1, fibonacci.size - 2), natural(64)).map { case (n, g) => (fibonacci(n + 1) * g, fibonacci(n) * g) },
    Gen.zip(Gen.choose(0, 4000), Gen.choose(0, 1700), natural).map { case (a, b, x) => ((BigInt(1) << a) * BigInt(5).pow(b), x) },
    Gen.zip(natural, Gen.choose(1, 1000)).map { case (x, k) => (x, x + k) },
    natural.map(x => (x, x)),
    Gen.zip(signed, Gen.oneOf(BigInt(0), BigInt(1), BigInt(-1))),
    Gen.zip(natural(4096), natural(520))
  )

  /** Rationals wide and narrow, unbalanced both ways, integers, zero and exact halves (the ties). */
  private val ratio: Gen[Ratio] = Gen.oneOf(
    Gen.zip(signed, positive).map { case (n, d) => Ratio.of(n, d).fixture },
    Gen.zip(natural(4096), Gen.choose(1, 1763), Gen.oneOf(1, -1)).map { case (n, k, s) => Ratio.of(n * s, BigInt(5).pow(k)).fixture },
    signed.map(Ratio.integer),
    signed.map(k => Ratio.of(k * 2 + 1, 2).fixture),
    Gen.const(Ratio.Zero)
  )

  /** Pairs whose crosswise gcds are not 1: `(g p)/(h q)` by `(h s)/(g t)`, as well as independent pairs. */
  private val factorPair: Gen[(Ratio, Ratio)] = Gen.oneOf(
    Gen.zip(ratio, ratio),
    Gen.zip(positive, positive, positive, positive, positive, positive, Gen.oneOf(1, -1), Gen.oneOf(1, -1)).map {
      case (g, h, p, q, s, t, u, v) => (Ratio.of(g * p * u, h * q).fixture, Ratio.of(h * s * v, g * t).fixture)
    },
    Gen.choose(1, 4095).map(n => (Ratio.integer(jacobsthal(n + 1)), Ratio.of(1, jacobsthal(n)).fixture))
  )

  // ---- gcd

  test("the gcd equals BigInt's at every width, sign and shape") {
    forall(gcdPair) {
      case (a, b) =>
        val g = Ratio.gcd(a, b)
        expect.same(a.gcd(b), g).and(expect.same(g, Ratio.gcd(b, a)))
    }
  }

  pureTest("the gcd of the shapes that cost Java's binary gcd one pass a bit") {
    val shapes = List(
      (jacobsthal(4096), jacobsthal(4095)),
      (jacobsthal(4095), jacobsthal(4094)),
      (jacobsthal(2048), jacobsthal(2047)),
      (fibonacci.last, fibonacci(fibonacci.size - 2)),
      (BigInt(2).pow(4095), jacobsthal(4095)),
      (BigInt(5).pow(1763), jacobsthal(4095) * jacobsthal(4093))
    )
    shapes.map { case (a, b) => expect.same(a.gcd(b), Ratio.gcd(a, b)) }.reduce(_ and _)
  }

  // ---- *

  test("a crosswise-reduced product has the parts one gcd of the full products gives") {
    forall(factorPair) {
      case (a, b) =>
        val product = a * b
        expect
          .same(productRef(a, b), (product.numerator, product.denominator))
          .and(expect.same((product.numerator, product.denominator), ((b * a).numerator, (b * a).denominator)))
    }
  }

  pureTest("products at the edges: zero, one, signs, integers, and a rational by its inverse") {
    val third = Ratio.of(1, 3).fixture
    val wide = Ratio.of(jacobsthal(4096), jacobsthal(4095)).fixture
    def parts(r: Ratio): (BigInt, BigInt) = (r.numerator, r.denominator)
    expect
      .same((BigInt(0), BigInt(1)), parts(Ratio.Zero * wide))
      .and(expect.same((BigInt(0), BigInt(1)), parts(wide * Ratio.Zero)))
      .and(expect.same(parts(wide), parts(Ratio.One * wide)))
      .and(expect.same(parts(-wide), parts(wide * -Ratio.One)))
      .and(expect.same((BigInt(1), BigInt(1)), parts(wide * wide.inverse.fixture)))
      .and(expect.same((BigInt(-1), BigInt(1)), parts(-wide * wide.inverse.fixture)))
      .and(expect.same((BigInt(2), BigInt(1)), parts(Ratio.integer(6) * third)))
      .and(expect.same((BigInt(-2), BigInt(3)), parts(Ratio.integer(-2) * third)))
      .and(expect.same((BigInt(42), BigInt(1)), parts(Ratio.integer(6) * Ratio.integer(7))))
  }

  // ---- rounding

  test("each rounding equals its previous implementation") {
    forall(ratio) { r =>
      expect
        .same(floorRef(r), r.floor)
        .and(expect.same(ceilRef(r), r.ceil))
        .and(expect.same(halfUpRef(r), r.roundHalfUp))
        .and(expect.same(halfEvenRef(r), r.roundHalfEven))
    }
  }

  pureTest("rounding of both signs, exact integers and ties: floor, ceil, half up, half even") {
    val big = BigInt(2).pow(4095)
    def row(r: Ratio, floor: BigInt, ceil: BigInt, halfUp: BigInt, halfEven: BigInt): Expectations =
      expect.same((floor, ceil, halfUp, halfEven), (r.floor, r.ceil, r.roundHalfUp, r.roundHalfEven))
    def q(n: BigInt, d: BigInt): Ratio = Ratio.of(n, d).fixture
    List(
      row(q(7, 2), 3, 4, 4, 4),
      row(q(-7, 2), -4, -3, -4, -4),
      row(q(5, 2), 2, 3, 3, 2),
      row(q(-5, 2), -3, -2, -3, -2),
      row(q(1, 2), 0, 1, 1, 0),
      row(q(-1, 2), -1, 0, -1, 0),
      row(q(1, 3), 0, 1, 0, 0),
      row(q(-1, 3), -1, 0, 0, 0),
      row(q(2, 3), 0, 1, 1, 1),
      row(q(-2, 3), -1, 0, -1, -1),
      row(q(8, 3), 2, 3, 3, 3),
      row(q(-8, 3), -3, -2, -3, -3),
      row(Ratio.integer(6), 6, 6, 6, 6),
      row(Ratio.integer(-6), -6, -6, -6, -6),
      row(Ratio.Zero, 0, 0, 0, 0),
      row(q(big * 2 + 1, 2), big, big + 1, big + 1, big),
      row(q(-(big * 2 + 1), 2), -big - 1, -big, -big - 1, -big),
      row(q(big * 2 + 3, 2), big + 1, big + 2, big + 2, big + 2),
      row(q(-(big * 2 + 3), 2), -big - 2, -big - 1, -big - 2, -big - 2),
      row(q(big * 3 + 1, 3), big, big + 1, big, big),
      row(q(-(big * 3 + 2), 3), -big - 1, -big, -big - 1, -big - 1),
      row(Ratio.integer(big), big, big, big, big)
    ).reduce(_ and _)
  }
}
