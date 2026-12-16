package xyz.kd5ujc.benchmarks

import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.jlvm.{GasSchedule, Merging, OpCost, Rate, Search}

/**
 * How an operation's timings at a case's small and large sizes fit its size charge ([[GasCalibration]]). Two timings
 * fix one rate: only a fit in which a single term's units differ between the sizes yields a slope.
 */
sealed trait Fit

object Fit {

  /** No term's units differ between the sizes: the time is a base alone, less every term at its scheduled rate. */
  final case class Flat(base: Double) extends Fit

  /** One term's units differ, the others held fixed: its gas per unit, and the base less every term's charge. */
  final case class Slope(term: CalibrationFit.Term, base: Double, perUnit: Double) extends Fit

  /** Two or more terms' units differ between the sizes: two timings cannot separate their rates. */
  final case class Underdetermined(varying: Vector[CalibrationFit.Term]) extends Fit
}

object CalibrationFit {

  /** A term of an operation's charge: the units the small and the large case give it. */
  sealed trait Term {
    def small: Long
    def large: Long
    def varies: Boolean = small != large

    /** The schedule's gas for the small case's units. */
    def scheduled: Double
  }

  object Term {

    /** A size rate, in its unit. */
    final case class Sized(rate: Rate, small: Long, large: Long) extends Term {
      def scheduled: Double = rate.perUnit.value.toDouble * small
    }

    /** A map search ([[Search]]), in the gas the schedule charges it: its slope is gas a scheduled gas. */
    final case class Searched(search: Search, small: Long, large: Long) extends Term {
      def scheduled: Double = small.toDouble
    }

    /** A maps merge ([[Merging]]), in the gas the schedule charges it: its slope is gas a scheduled gas. */
    final case class Merged(merging: Merging, small: Long, large: Long) extends Term {
      def scheduled: Double = small.toDouble
    }
  }

  /**
   * The terms of `cost` on the two cases: one per distinct rate of the arguments' positions, summed over the positions
   * charged at it, then one per extra rate, summed over every argument, then the search and the merge, if it has them.
   */
  def terms(cost: OpCost, small: Vector[CanonicalValue], large: Vector[CanonicalValue]): Vector[Term] = {
    def positional(args: Vector[CanonicalValue], rate: Rate): Long =
      args.indices.foldLeft(0L)((n, i) => if (cost.rate(i) == rate) n + GasSchedule.units(rate.unit, args(i)) else n)
    def every(args: Vector[CanonicalValue], rate: Rate): Long =
      args.foldLeft(0L)((n, v) => n + GasSchedule.units(rate.unit, v))
    val rates = (small.indices ++ large.indices).map(cost.rate).distinct.toVector
    rates.map(r => Term.Sized(r, positional(small, r), positional(large, r))) ++
    cost.extra.map(r => Term.Sized(r, every(small, r), every(large, r))) ++
    cost.search.map(s => Term.Searched(s, GasSchedule.searched(s, small).value, GasSchedule.searched(s, large).value)) ++
    cost.merging.map(m => Term.Merged(m, GasSchedule.merged(m, small).value, GasSchedule.merged(m, large).value))
  }

  /** The fit of timings `ts` and `tl` (microseconds) at `gasPerMicro` gas a microsecond. */
  def fit(terms: Vector[Term], ts: Double, tl: Double, gasPerMicro: Double): Fit = {
    def charged(held: Vector[Term]): Double = held.foldLeft(0.0)((g, t) => g + t.scheduled)
    terms.filter(_.varies) match {
      case Vector() => Fit.Flat(math.max(ts * gasPerMicro - charged(terms), 0.0))
      case Vector(v) =>
        val per = math.max((tl - ts) * gasPerMicro / (v.large - v.small).toDouble, 0.0)
        val base = math.max(ts * gasPerMicro - per * v.small - charged(terms.filterNot(_ == v)), 0.0)
        Fit.Slope(v, base, per)
      case varying => Fit.Underdetermined(varying)
    }
  }
}
