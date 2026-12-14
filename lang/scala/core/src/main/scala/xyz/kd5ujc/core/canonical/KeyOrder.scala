package xyz.kd5ujc.core.canonical

/**
 * How canonical maps order and measure their keys: the one seam through which a map touches a key. Every map is a
 * `TreeMap` in this order, so a key is only ever compared, never hashed (keys chosen to collide cannot slow a map
 * down). Production uses [[KeyOrder.Default]]; a test passes one that counts its calls, which bounds the work of map
 * operations on adversarial keys without timing them.
 *
 * Every order compares and measures keys exactly as [[KeyOrder.Default]] does: both are final here, and an order may
 * only observe them. So two equal maps iterate their entries in step and cache one weight whichever orders built them,
 * which [[CanonicalValue.same]] relies on. The encoder sorts entries by their encoded keys, not in this order.
 */
abstract class KeyOrder private[canonical] () extends Ordering[String] {

  /**
   * UTF-16 code unit order (`String.compareTo`): a comparison reads only up to the keys' first difference. The
   * canonical order of encoded keys (shorter UTF-8 first) would need both keys' UTF-8 lengths, which a JVM string does
   * not keep, so every comparison would scan both keys whole.
   */
  final def compare(a: String, b: String): Int = {
    compared(a, b)
    a.compareTo(b)
  }

  /** The UTF-8 length of `key`, or -1 when it holds an unpaired surrogate: one pass over it. */
  final def measure(key: String): Long = {
    measured(key)
    Utf16.measure(key)
  }

  /** Told of each comparison before it is made: a test's order counts it; [[KeyOrder.Default]] does nothing. */
  protected def compared(a: String, b: String): Unit

  /** Told of each key before it is measured: a test's order counts it; [[KeyOrder.Default]] does nothing. */
  protected def measured(key: String): Unit
}

object KeyOrder {

  /** The order of every map outside tests: it observes nothing. */
  object Default extends KeyOrder {
    protected def compared(a:   String, b: String): Unit = ()
    protected def measured(key: String): Unit = ()
  }
}
