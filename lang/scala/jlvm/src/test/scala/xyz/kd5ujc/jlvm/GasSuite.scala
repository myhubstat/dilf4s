package xyz.kd5ujc.jlvm

import cats.syntax.all._

import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import weaver.SimpleIOSuite
import weaver.scalacheck.{CheckConfig, Checkers}

object GasSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = CheckConfig.default.withMinimumSuccessful(2000)

  pureTest("gas arithmetic saturates instead of overflowing, and never goes negative") {
    expect
      .same(Long.MaxValue, (Gas.Max + Gas(1)).value)
      .and(expect.same(Long.MaxValue, (Gas(Long.MaxValue / 2 + 1) * 2).value))
      .and(expect.same(0L, Gas(-5).value))
      .and(expect.same(0L, (Gas(3) - Gas(10)).value))
      .and(expect.same(12L, (Gas(4) * 3).value))
  }

  /** Multiplication as first defined: saturating where `Long.MaxValue / n` says the product would overflow. */
  private def dividing(g: Long, n: Long): Long = if (n <= 0 || g == 0) 0L else if (g > Long.MaxValue / n) Long.MaxValue else g * n

  /** Amounts at the edges of every overflow: small, at 2^31 and 2^32, around the square root of `Long.MaxValue`, near it. */
  private val edges: List[Long] =
    List(0L, 1L, 2L, 3L, 4L, 7L, 70L, Int.MaxValue.toLong, 1L << 31, 1L << 32, 3037000499L, 3037000500L) ++
    List(Long.MaxValue / 3, Long.MaxValue / 3 + 1, Long.MaxValue / 2, Long.MaxValue / 2 + 1, Long.MaxValue - 1, Long.MaxValue)

  pureTest("gas multiplication is the dividing definition at every edge, with 0 for a factor of 0 or below") {
    val factors = edges ++ List(-1L, -3037000500L, Long.MinValue)
    // beside the edges, each factor's own boundary: the largest amount it does not overflow, and the next
    val pairs = (for { g <- edges; n <- factors } yield (g, n)) ++
      factors.filter(_ > 0).flatMap(n => List((Long.MaxValue / n, n), (Long.MaxValue / n + 1, n)).filter(_._1 >= 0))
    expect
      .same(pairs.map { case (g, n) => (g, n, dividing(g, n)) }, pairs.map { case (g, n) => (g, n, (Gas(g) * n).value) })
      .and(expect.same(9223372030926249001L, (Gas(3037000499L) * 3037000499L).value))
      .and(expect.same(Long.MaxValue, (Gas(3037000500L) * 3037000500L).value))
      .and(expect.same(0L, (Gas(5) * -1L).value))
      .and(expect.same(0L, (Gas.Zero * Long.MaxValue).value))
  }

  test("gas multiplication is the dividing definition for any amount and factor") {
    val amounts = Gen.oneOf(Gen.oneOf(edges), Gen.choose(0L, Long.MaxValue), Gen.choose(0L, 1L << 34))
    val factors = Gen.oneOf(Gen.oneOf(edges), Gen.choose(Long.MinValue, Long.MaxValue), Gen.choose(-4L, 1L << 34))
    forall(Gen.zip(amounts, factors)) {
      case (g, n) => expect.same((g, n, dividing(g, n)), (g, n, (Gas(g) * n).value))
    }
  }

  pureTest("a schedule's frame search is get's search, read again by every copy") {
    val S = GasSchedule.V3
    val get = S.cost(Op.Get)
    val doubled = get.copy(search = get.search.map(s => Search(s.perLevel * 2, s.perBlock * 2)))
    expect(S.frameSearch.isDefined, "v3's get searches")
      .and(expect.same(get.search, S.frameSearch))
      .and(expect.same(doubled.search, S.copy(ops = S.ops.updated(Op.Get, doubled)).frameSearch))
      .and(expect.same(None, S.copy(ops = S.ops - Op.Get).frameSearch))
  }

  pureTest("schedule v3 prices every operation of language version 1") {
    val unpriced = Op.values.toList.filterNot(GasSchedule.V3.ops.contains)
    expect(unpriced.isEmpty, s"unpriced: ${unpriced.map(_.wire).mkString(", ")}")
  }

  pureTest("a position's own rate: a sigma message pays the hashing rate, the proposition and proof the curve rate") {
    import xyz.kd5ujc.core.canonical.CanonicalValue.CBytes
    import scodec.bits.ByteVector
    def sized(prop: Int, proof: Int, message: Int) =
      GasSchedule.V3
        .sized(
          Op.SigmaVerify,
          Vector(
            CBytes(ByteVector.fill(prop.toLong)(1)),
            CBytes(ByteVector.fill(proof.toLong)(1)),
            CBytes(ByteVector.fill(message.toLong)(1))
          )
        )
        .value
    expect
      .same(1000L, sized(10, 56, 1032) - sized(10, 56, 32))
      .and(expect.same(GasSchedule.V3.cost(Op.SigmaVerify).perUnit.value * 1000, sized(10, 1056, 32) - sized(10, 56, 32)))
      .and(
        expect.same(
          // per unit of weight (2 each), and per operand: bytes have no limbs
          GasSchedule.V3.cost(Op.Add).perUnit.value * 4 + 2 * GasSchedule.V3
            .cost(Op.Add)
            .extra
            .map(r => GasSchedule.units(r.unit, CBytes(ByteVector(1))) * r.perUnit.value)
            .sum,
          GasSchedule.V3.sized(Op.Add, Vector(CBytes(ByteVector(1)), CBytes(ByteVector(1)))).value
        )
      )
  }

  pureTest("limb-squared units: numbers only; integers count only under Limbs2; a rational's gcd costs GcdLimbs more") {
    import xyz.kd5ujc.core.canonical.CanonicalValue
    import xyz.kd5ujc.numerics.Ratio
    val big = xyz.kd5ujc.core.canonical.CanonicalGens.int(BigInt(1) << 4000)
    val q =
      CanonicalValue.number(Ratio.of(BigInt(1) << 1000, (BigInt(1) << 600) + 1).fixture).fixture
    val limbs = GasSchedule.GcdLimbs + 24
    expect
      .same(62L * 62, GasSchedule.units(SizeUnit.Limbs2, big))
      .and(expect.same(0L, GasSchedule.units(SizeUnit.RationalLimbs2, big)))
      .and(expect.same(limbs * limbs, GasSchedule.units(SizeUnit.RationalLimbs2, q)))
      .and(expect.same(limbs * limbs, GasSchedule.units(SizeUnit.Limbs2, q)))
      .and(expect.same(0L, GasSchedule.units(SizeUnit.Limbs2, CanonicalValue.CInt(7))))
      .and(expect.same(0L, GasSchedule.units(SizeUnit.Limbs2, CanonicalValue.True)))
      .and(expect.same(q.weight, GasSchedule.units(SizeUnit.RationalWeight, q)))
      .and(expect.same(0L, GasSchedule.units(SizeUnit.RationalWeight, big)))
  }

  pureTest("schedule v3's walks pay per node and per unit of weight; merkle_verify's claim alone pays per node") {
    import xyz.kd5ujc.core.canonical.CanonicalValue
    import xyz.kd5ujc.core.canonical.CanonicalValue.CBytes
    import scodec.bits.ByteVector
    // {"abc": "defgh"}: the map, its key and its value are 3 nodes; the key's 3 bytes and the value's 5 are its payload
    val m = CanonicalValue.map(Vector("abc" -> CanonicalValue.text("defgh").fixture)).fixture
    val pair = CanonicalValue.array(Vector(m, m)).fixture
    val one = CanonicalValue.array(Vector(m)).fixture
    val (head, proof) = (CBytes(ByteVector.fill(32L)(1)), CBytes(ByteVector.fill(10L)(1)))
    def sized(op: Op, args: CanonicalValue*): Long = GasSchedule.V3.sized(op, args.toVector).value
    expect
      .same((3L, 11L), (GasSchedule.units(SizeUnit.Nodes, m), GasSchedule.units(SizeUnit.Weight, m)))
      .and(expect.same((7L, 23L), (GasSchedule.units(SizeUnit.Nodes, pair), GasSchedule.units(SizeUnit.Weight, pair))))
      .and(expect.same(2L * (11L * 3L + 11L), sized(Op.Eq, m, m)))
      .and(expect.same(2L * (11L * 3L + 11L), sized(Op.StrictNe, m, m)))
      .and(expect.same((17L * 3L + 11L + 1L) + (17L * 4L + 12L + 1L), sized(Op.In, m, one)))
      .and(expect.same(711L * 2L + 20L * 7L + 4L * 23L, sized(Op.Unique, pair)))
      .and(expect.same(2L * (462L * 2L + 20L * 7L + 4L * 23L), sized(Op.Intersect, pair, pair)))
      .and(expect.same(13L * head.weight + (5L * 3L + 8L * 11L) + 13L * proof.weight, sized(Op.MerkleVerify, head, m, proof)))
  }

  pureTest("a map's depth bound is ceil(log2(n + 1)); a search pays one level more, for the key") {
    expect
      .same(List(0L, 1L, 2L, 2L, 3L, 3L, 4L, 24L, 25L), List(0L, 1L, 2L, 3L, 4L, 6L, 8L, (1L << 24) - 1, 1L << 24).map(GasSchedule.depth))
      .and(expect.same(1L, GasSchedule.levels(0L)))
      .and(expect.same(GasSchedule.depth(1000L) + 1, GasSchedule.levels(1000L)))
  }

  pureTest("get, has, set and unset charge each level of the search, and each SearchBlock of the key at each level") {
    import xyz.kd5ujc.core.canonical.CanonicalValue
    def text(s: String) = CanonicalValue.text(s).fixture
    val map = CanonicalValue.map((0 until 1000).map(i => s"k$i" -> CanonicalValue.CInt(i))).fixture
    val key = text("k" * (3 * Values.SearchBlock + 5))
    List(Op.Get, Op.Has, Op.Set, Op.Unset).foldLeft(success) { (acc, op) =>
      val s = GasSchedule.V3.cost(op).search.get
      val levels = GasSchedule.levels(1000L)
      acc
        .and(expect.same(((s.perLevel + s.perBlock * 3L) * levels).value, GasSchedule.V3.sized(op, Vector(map, key)).value))
        .and(expect.same((s.perLevel * levels).value, GasSchedule.V3.sized(op, Vector(map, text("k"))).value))
        .and(expect.same(0L, GasSchedule.V3.sized(op, Vector(text("m"), key)).value))
    }
  }

  pureTest("merging maps charges each entry after the first map at each level of all their entries; arrays do not") {
    import xyz.kd5ujc.core.canonical.CanonicalValue
    def m(n: Int) = CanonicalValue.map((0 until n).map(i => s"k$i" -> CanonicalValue.CInt(i))).fixture
    val (a, b, c) = (m(100), m(30), m(5))
    val mg = GasSchedule.V3.cost(Op.Merge).merging.get
    val perUnit = GasSchedule.V3.cost(Op.Merge).perUnit
    val plain = perUnit * (a.weight + b.weight + c.weight)
    val merged = (mg.perLevel * 35L + mg.perBlock * ((b.weight + c.weight) / Values.SearchBlock)) * GasSchedule.levels(135L)
    val arr = CanonicalValue.array(Vector(CanonicalValue.CInt(1))).fixture
    expect
      .same((plain + merged).value, GasSchedule.V3.sized(Op.Merge, Vector(a, b, c)).value)
      .and(expect.same((perUnit * a.weight).value, GasSchedule.V3.sized(Op.Merge, Vector(a)).value))
      .and(expect.same((perUnit * (a.weight + arr.weight)).value, GasSchedule.V3.sized(Op.Merge, Vector(a, arr)).value))
  }

  pureTest("sizedWithin is sized's sum when the cap pays for it, and otherwise the first prefix's sum above the cap") {
    import xyz.kd5ujc.core.canonical.CanonicalValue
    import xyz.kd5ujc.numerics.Ratio
    val V1 = GasSchedule.V3
    val text = CanonicalValue.text("k" * 300).fixture
    val small = CanonicalValue.map(Vector("a" -> CanonicalValue.CInt(1))).fixture
    val large = CanonicalValue.map((0 until 40).map(i => s"key$i" -> CanonicalValue.CInt(i))).fixture
    val third = CanonicalValue.number(Ratio.of(1, 3).fixture).fixture
    val wide: CanonicalValue = CanonicalValue.int(BigInt(1) << 300).fixture
    val lists: Vector[Vector[CanonicalValue]] = Vector(
      Vector.empty,
      Vector(small),
      Vector(large, text),
      Vector(large, text, small),
      Vector(small, large, small, large),
      Vector(third, wide, third, CanonicalValue.CInt(7), text),
      Vector.fill(50)(wide)
    )
    // the charge by its definition: each argument at its position's rate and the extra rates, a search with the second
    // argument, a merging after the last
    def prefixes(c: OpCost, args: Vector[CanonicalValue]): Vector[Gas] =
      args.indices.toVector
        .scanLeft(Gas.Zero) { (total, i) =>
          val own = (c.rate(i) +: c.extra).foldLeft(total)((t, r) => t + r.perUnit * GasSchedule.units(r.unit, args(i)))
          if (i == 1) c.search.fold(own)(s => own + GasSchedule.searched(s, args)) else own
        }
        .drop(1)
    def whole(c: OpCost, args: Vector[CanonicalValue]): Gas = {
      val each = args.zipWithIndex.foldLeft(Gas.Zero) {
        case (total, (v, i)) => (c.rate(i) +: c.extra).foldLeft(total)((t, r) => t + r.perUnit * GasSchedule.units(r.unit, v))
      }
      val searched = c.search.fold(each)(s => each + GasSchedule.searched(s, args))
      c.merging.fold(searched)(mg => searched + GasSchedule.merged(mg, args))
    }
    val cases = for {
      op   <- Op.values.toVector
      args <- lists
    } yield (op, args)
    val searching = cases.count { case (op, args) => V1.cost(op).search.exists(GasSchedule.searched(_, args).value > 0) }
    val merging = cases.count { case (op, args) => V1.cost(op).merging.exists(GasSchedule.merged(_, args).value > 0) }
    expect
      .same(8, searching)
      .and(expect.same(1, merging))
      .and(cases.foldMap {
        case (op, args) =>
          val c = V1.cost(op)
          val full = whole(c, args)
          val sums = prefixes(c, args)
          val caps = (Vector(Gas.Zero, Gas(1), full, Gas(full.value - 1), Gas.Max) ++ sums ++ sums.map(g => Gas(g.value - 1))).distinct
          expect
            .same(full.value, V1.sized(op, args).value)
            .and(caps.foldMap { cap =>
              val expected = sums.find(g => !(g <= cap)).getOrElse(full)
              expect.same(expected.value, V1.sizedWithin(op, args, cap).value)
            })
      })
  }

  pureTest("within stops at the first sum above the cap and reads no position past it") {
    final case class ReadPast(index: Int) extends RuntimeException(s"position $index was read past the cap")
    def upTo(last: Int)(total: Gas, i: Int): Gas = if (i > last) throw ReadPast(i) else total + Gas(10)
    def within(start: Long, count: Int, cap: Long, last: Int): Either[Long, Long] =
      GasSchedule.within(Gas(start), count, Gas(cap))(upTo(last)).bimap(_.value, _.value)
    expect
      .same(Left(35L), within(5, 1000000, 34, last = 2))
      .and(expect.same(Left(35L), within(5, Int.MaxValue, 25, last = 2)))
      .and(expect.same(Right(35L), within(5, 3, 35, last = 2)))
      .and(expect.same(Right(5L), within(5, 0, 0, last = -1)))
      .and(expect.same(Left(15L), within(5, 3, 0, last = 0)))
  }
}
