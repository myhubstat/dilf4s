package xyz.kd5ujc.benchmarks

import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.canonical.CanonicalValue.CInt
import xyz.kd5ujc.jlvm.{Gas, GasSchedule, Merging, Op, OpCost, Rate, Search, SizeUnit}

import weaver.SimpleIOSuite

import CalibrationFit.Term.{Merged, Searched, Sized}

object CalibrationFitSuite extends SimpleIOSuite {

  private def t(s:          String): CanonicalValue = FixtureFailure.get(CanonicalValue.text(s))
  private def ints(n:       Int): CanonicalValue = FixtureFailure.get(CanonicalValue.array(Vector.tabulate(n)(i => CInt(i.toLong))))
  private def rate(perUnit: Long, unit: SizeUnit): Rate = Rate(Gas(perUnit), unit)

  private def map(n: Int): CanonicalValue =
    FixtureFailure.get(CanonicalValue.map(Vector.tabulate(n)(i => s"k$i" -> (CInt(i.toLong): CanonicalValue))))

  private val in = GasSchedule.V3.cost(Op.In)

  pureTest("in's substring cases hold its nodes and elements fixed, so their weight alone varies") {
    val terms = CalibrationFit.terms(in, Vector(t("zz"), t("a" * 16)), Vector(t("zz"), t("a" * 64000)))
    expect
      .same(
        Vector(
          Sized(rate(17, SizeUnit.Nodes), 2L, 2L),
          Sized(rate(1, SizeUnit.Weight), 20L, 64004L),
          Sized(rate(1, SizeUnit.Elements), 2L, 2L)
        ),
        terms
      )
      .and(
        expect.same(
          Fit.Slope(Sized(rate(1, SizeUnit.Weight), 20L, 64004L), 1000.0 - 2.0 * 20 - (17.0 * 2 + 1.0 * 2), 2.0),
          CalibrationFit.fit(terms, 1000.0, 1000.0 + 2.0 * 63984, 1.0)
        )
      )
  }

  pureTest("in's array-membership cases vary nodes, weight and elements together, so no slope is fitted") {
    val terms = CalibrationFit.terms(in, Vector(CInt(-1), ints(4)), Vector(CInt(-1), ints(8000)))
    expect.same(
      Fit.Underdetermined(
        Vector(
          Sized(rate(17, SizeUnit.Nodes), 6L, 8002L),
          Sized(rate(1, SizeUnit.Weight), 6L, 8002L),
          Sized(rate(1, SizeUnit.Elements), 5L, 8001L)
        )
      ),
      CalibrationFit.fit(terms, 1.0, 9.0, 150.0)
    )
  }

  pureTest("a position with a rate of its own is a term of its own") {
    val cost = OpCost(Gas(1000), Gas(5), SizeUnit.Weight).at(1, 7, SizeUnit.Nodes)
    expect.same(
      Vector(Sized(rate(5, SizeUnit.Weight), 2L, 2L), Sized(rate(7, SizeUnit.Nodes), 5L, 9L)),
      CalibrationFit.terms(cost, Vector(CInt(1), ints(4), CInt(2)), Vector(CInt(1), ints(8), CInt(2)))
    )
  }

  pureTest("one varying term yields its slope, with the fixed terms charged at their rates") {
    val fixed = Sized(rate(4, SizeUnit.Nodes), 3L, 3L)
    val varying = Sized(rate(1, SizeUnit.Weight), 10L, 410L)
    expect.same(Fit.Slope(varying, 300.0 - 3.0 * 10 - 12.0, 3.0), CalibrationFit.fit(Vector(fixed, varying), 2.0, 10.0, 150.0))
  }

  pureTest("no varying term is a base alone, and neither a slope nor a base is negative") {
    val fixed = Sized(rate(4, SizeUnit.Nodes), 3L, 3L)
    val varying = Sized(rate(1, SizeUnit.Weight), 10L, 410L)
    expect
      .same(Fit.Flat(300.0 - 12.0), CalibrationFit.fit(Vector(fixed), 2.0, 9.0, 150.0))
      .and(expect.same(Fit.Slope(varying, 150.0, 0.0), CalibrationFit.fit(Vector(varying), 1.0, 0.5, 150.0)))
      .and(expect.same(Fit.Slope(varying, 0.0, 3.0), CalibrationFit.fit(Vector(fixed, varying), 0.0, 8.0, 150.0)))
  }

  pureTest("get's search grows with the map's levels while no size rate does, so the search alone has a slope") {
    val terms = CalibrationFit.terms(GasSchedule.V3.cost(Op.Get), Vector(map(4), t("k1")), Vector(map(8000), t("k1")))
    val search = Searched(Search(Gas(3), Gas(1)), 12L, 42L)
    expect
      .same(Vector(Sized(rate(0, SizeUnit.None), 0L, 0L), search), terms)
      .and(expect.same(Fit.Slope(search, 300.0 - 2.5 * 12, 2.5), CalibrationFit.fit(terms, 2.0, 2.5, 150.0)))
  }

  pureTest("merge's weight rate and its merge charge vary together, so no slope is fitted") {
    val terms = CalibrationFit.terms(GasSchedule.V3.cost(Op.Merge), Vector(map(4), map(4)), Vector(map(8000), map(8000)))
    expect.same(
      Fit.Underdetermined(
        Vector(Sized(rate(8, SizeUnit.Weight), 34L, 109782L), Merged(Merging(Gas(12), Gas(2)), 240L, 1452840L))
      ),
      CalibrationFit.fit(terms, 1.0, 9.0, 150.0)
    )
  }
}
