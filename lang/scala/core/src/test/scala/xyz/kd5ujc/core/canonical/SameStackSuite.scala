package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.test.fixture
import xyz.kd5ujc.test.stack.StackProbe

import weaver.SimpleIOSuite

/**
 * [[CanonicalValue.same]] recurses once a level of nesting, at most three frames a level, and a value has at most
 * [[CanonicalValue.MaxDepth]] levels: two values as deep as a value may be, through arrays read by index, arrays read by
 * iterators, maps, and all three in turn, compare on half a normal stack ([[StackProbe.Bytes]]), alone in a cold JVM,
 * before the JIT has compiled the walk. On JDK 21, in a cold JVM, each comparison fitted in 224 KiB, and with the
 * derived equality in place of `same` some needed more than 320.
 */
object SameStackSuite extends SimpleIOSuite {

  /** How a chain wraps the level below it. */
  private enum Level {

    /** An array of one element, read by index. */
    case Indexed

    /** An array of 33 elements, more than are read by index, the level below last: read by iterators. */
    case Iterated

    /** A map of one key. */
    case Keyed
  }

  private def wrap(level: Level, below: CanonicalValue): CanonicalValue = level match {
    case Level.Indexed  => CanonicalValue.array(Vector(below)).fixture
    case Level.Iterated => CanonicalValue.array(Vector.fill[CanonicalValue](32)(CInt(0)) :+ below).fixture
    case Level.Keyed    => CanonicalValue.map(Vector("a" -> below)).fixture
  }

  /** [[CanonicalValue.MaxDepth]] levels over `leaf`, the level at each depth the next of `levels` in turn. */
  private def chain(levels: List[Level], leaf: CanonicalValue): CanonicalValue =
    (0 until CanonicalValue.MaxDepth).foldLeft(leaf)((v, i) => wrap(levels(i % levels.size), v))

  test("values as deep as a value may be compare on half a normal stack, equal or differing at the bottom") {
    val kinds = List(List(Level.Indexed), List(Level.Iterated), List(Level.Keyed), List(Level.Indexed, Level.Iterated, Level.Keyed))
    StackProbe.fits("values MaxDepth deep") {
      kinds.map { levels =>
        val (x, y, z) = (chain(levels, CInt(1)), chain(levels, CInt(1)), chain(levels, CInt(2)))
        (x.depth, CanonicalValue.same(x, y), CanonicalValue.same(x, z), CanonicalValue.same(z, x))
      }
    }(rs => expect.same(List.fill(4)((CanonicalValue.MaxDepth, true, false, false)), rs))
  }
}
