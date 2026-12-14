package xyz.kd5ujc.core.canonical

import scala.annotation.tailrec

/**
 * Entries taken one at a time in the canonical order of their encoded keys (the shorter UTF-8 first, then code-point
 * order), the order a reader of an encoded map meets them in and a typed encoder takes a caller's map's values in, from
 * a leftist heap: each key measured once, the heap built in a linear number of comparisons (merged pairwise, a round at
 * a time), and each entry taken in a logarithmic number, so the first `k` of `n` entries cost `O(n + k log n)`
 * comparisons and no entry past the last taken is put in order. A merge descends the two heaps' right spines, each at
 * most `log2(n + 1)` long, so it takes no more stack. A caller's key may hold an unpaired surrogate, which no encoded
 * key can: it ranks as its own code point, three bytes long (`canonical-encoding.md` section 2), the order of the keys'
 * WTF-8 bytes, as TypeScript's `compareCodePoints` orders them.
 */
private[canonical] object EncodedOrder {

  /** An entry, its key's length measured once: its UTF-8 length, an unpaired surrogate three bytes. */
  final private case class Keyed[+A](length: Long, key: String, value: A)

  private sealed trait Heap[+A]

  private case object Leaf extends Heap[Nothing]

  /** A heap's least entry above its two heaps, the right one's rank (its right spine's length) the lesser. */
  final private case class Node[+A](rank: Int, top: Keyed[A], left: Heap[A], right: Heap[A]) extends Heap[A]

  /** `a` before `b` in the encoded keys' order (no two keys of one map are equal). */
  private def before(a: Keyed[Any], b: Keyed[Any]): Boolean =
    a.length < b.length || (a.length == b.length && compare(a.key, b.key) < 0)

  /**
   * Code-point order, an unpaired surrogate its own code point: [[CodePointOrder]] on text. Where the keys first differ,
   * after a high surrogate both hold, the code points that high surrogate starts are compared (a pair, or the surrogate
   * alone), and when both stand alone, the code points after it.
   */
  private[canonical] def compare(a: String, b: String): Int = {
    @tailrec
    def common(i: Int): Int = if (i < a.length && i < b.length && a.charAt(i) == b.charAt(i)) common(i + 1) else i
    val l = common(0)
    if (l == a.length || l == b.length) Integer.compare(a.length, b.length)
    else {
      val from = if (l > 0 && Character.isHighSurrogate(a.charAt(l - 1))) l - 1 else l
      val (x, y) = (a.codePointAt(from), b.codePointAt(from))
      if (x != y) Integer.compare(x, y) else Integer.compare(a.codePointAt(l), b.codePointAt(l))
    }
  }

  private def rank(h: Heap[Any]): Int =
    h match {
      case Leaf         => 0
      case n: Node[Any] => n.rank
    }

  private def node[A](top: Keyed[A], a: Heap[A], b: Heap[A]): Heap[A] =
    if (rank(a) >= rank(b)) Node(rank(b) + 1, top, a, b) else Node(rank(a) + 1, top, b, a)

  private def merge[A](a: Heap[A], b: Heap[A]): Heap[A] =
    (a, b) match {
      case (Leaf, _) => b
      case (_, Leaf) => a
      case (x @ Node(_, _, _, _), y @ Node(_, _, _, _)) =>
        if (before(x.top, y.top)) node(x.top, x.left, merge(x.right, y)) else node(y.top, y.left, merge(x, y.right))
    }

  /** One heap of `heaps`, merged in pairs a round at a time: a linear number of comparisons in all. */
  @tailrec
  private def built[A](heaps: Vector[Heap[A]]): Heap[A] =
    if (heaps.sizeIs <= 1) heaps.headOption.getOrElse(Leaf)
    else built(heaps.grouped(2).map(_.foldLeft(Leaf: Heap[A])(merge)).toVector)

  /** `entries` in the encoded keys' order, each put in order only when it is reached. */
  def of[A](entries: Iterator[(String, A)]): LazyList[(String, A)] =
    LazyList.unfold(built(entries.map { case (k, v) => node[A](Keyed(Utf16.chargedLength(k), k, v), Leaf, Leaf) }.toVector)) {
      case Leaf               => None
      case Node(_, top, l, r) => Some((top.key -> top.value, merge(l, r)))
    }
}
