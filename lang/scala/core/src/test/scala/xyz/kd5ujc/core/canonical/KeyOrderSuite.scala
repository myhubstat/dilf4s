package xyz.kd5ujc.core.canonical

import scala.compiletime.testing.{Error, typeCheckErrors}

import weaver.{Expectations, SimpleIOSuite}

/**
 * Every [[KeyOrder]] compares and measures keys as [[KeyOrder.Default]] does, which [[CanonicalValue.same]] relies on to
 * read two equal maps' entries in step and to compare the weights they cached. In the canonical package, where its
 * constructor is open, an order may observe its comparisons and measures, and the compiler refuses one that would
 * change them. Each refusal is paired with a control written the same way that compiles.
 */
object KeyOrderSuite extends SimpleIOSuite {

  private def refused(what: String, errors: List[Error], fragment: String): Expectations =
    expect(errors.nonEmpty, s"$what compiles").and(
      expect(errors.exists(_.message.contains(fragment)), s"$what: ${errors.map(_.message).mkString("; ")}")
    )

  private def accepted(what: String, errors: List[Error]): Expectations =
    expect(errors.isEmpty, s"$what: ${errors.map(_.message).mkString("; ")}")

  pureTest("an order may observe its comparisons and measures, never compare or measure otherwise") {
    accepted(
      "an order that observes",
      typeCheckErrors(
        """new KeyOrder {
             protected def compared(a: String, b: String): Unit = ()
             protected def measured(key: String): Unit = ()
           }"""
      )
    )
      .and(
        refused(
          "an order that compares in reverse",
          typeCheckErrors(
            """new KeyOrder {
                 protected def compared(a: String, b: String): Unit = ()
                 protected def measured(key: String): Unit = ()
                 override def compare(a: String, b: String): Int = b.compareTo(a)
               }"""
          ),
          "final"
        )
      )
      .and(
        refused(
          "an order that measures otherwise",
          typeCheckErrors(
            """new KeyOrder {
                 protected def compared(a: String, b: String): Unit = ()
                 protected def measured(key: String): Unit = ()
                 override def measure(key: String): Long = 0L
               }"""
          ),
          "final"
        )
      )
  }

  pureTest("the counting order compares and measures as the default does, counting as it goes") {
    val keys = List("", "a", "b", "ab", "aa", "é", "😀", "￿", "\ud800", "a\udc00")
    val counting = new CountingKeys
    val pairs = for {
      a <- keys
      b <- keys
    } yield (a, b)
    expect
      .same(pairs.map { case (a, b) => KeyOrder.Default.compare(a, b) }, pairs.map { case (a, b) => counting.compare(a, b) })
      .and(expect.same(keys.map(KeyOrder.Default.measure), keys.map(counting.measure)))
      .and(expect.same(List(0L, 1L, 1L, 2L, 2L, 2L, 4L, 3L, -1L, -1L), keys.map(KeyOrder.Default.measure)))
      .and(expect.same(pairs.size.toLong, counting.comparisons.get))
  }
}
