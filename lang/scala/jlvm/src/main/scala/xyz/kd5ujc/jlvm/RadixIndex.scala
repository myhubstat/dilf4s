package xyz.kd5ujc.jlvm

import scala.annotation.tailrec

/**
 * An immutable crit-bit set over prefix-free typed keys. Branch bit positions strictly increase, and a short probe
 * stops before its end: a key of L bytes visits at most 8L branches per descent. Comparing the candidate reads at
 * most 2L bytes; insertion descends once more and rebuilds that path. Thus each operation takes O(L), including
 * absent keys and duplicates, without assumptions about key distribution or hashing.
 */
private[jlvm] final class RadixIndex private (root: Option[RadixIndex.Node]) {
  import RadixIndex._

  def contains(key: Key): (Boolean, Work) = root.fold((false, Work.Zero)) { node =>
    val (candidate, walked) = leaf(node, key, 0L, 0L)
    val (difference, compared) = differing(key, candidate)
    (difference.isEmpty, walked + compared)
  }

  def added(key: Key): Insertion = root match {
    case None => Insertion(new RadixIndex(Some(Leaf(key))), true, Work.Zero)
    case Some(node) =>
      val (candidate, walked) = leaf(node, key, 0L, 0L)
      val (difference, compared) = differing(key, candidate)
      difference.fold(Insertion(this, false, walked + compared)) { bit =>
        val (next, inserted) = insert(node, key, bit, Root, 0L)
        Insertion(new RadixIndex(Some(next)), true, walked + compared + inserted)
      }
  }
}

private[jlvm] object RadixIndex {

  /**
   * Length-prefixed payloads are prefix-free, including payloads with zero bytes. Payload access is O(1): every payload
   * is read in place, from a text's characters or one array, by a class test on its kind of payload ([[Payload]]), so
   * no read here dispatches on the kinds of key, or of byte string, the process has met elsewhere.
   */
  final class Key private (kind: Int, payloadLength: Long, private[RadixIndex] val payload: Payload) {
    val length: Long = 9L + payloadLength
    def byteAt(index: Long): Int =
      if (index < 8L) ((payloadLength >>> ((7L - index).toInt * 8)) & 255L).toInt
      else if (index == 8L) kind
      else payload.byteAt(index - 9L)
    private[RadixIndex] def bitAt(index: Long): Boolean = (byteAt(index >>> 3) & (128 >>> (index.toInt & 7))) != 0
  }

  object Key {

    /** A key of kind `kind` with no payload. */
    def empty(kind: Int): Key = new Key(kind, 0L, Payload.Empty)

    /** A key of kind `kind` whose payload is one byte, 1 for `true` and 0 for `false`. */
    def flag(kind: Int, value: Boolean): Key = new Key(kind, 1L, Payload.Flag(value))

    /** A key of kind `kind` whose payload is `text`'s UTF-16 units, each as two bytes, the high one first. */
    def units(kind: Int, text: String): Key = new Key(kind, text.length.toLong * 2L, Payload.Units(text))

    /** A key of kind `kind` whose payload is `bytes`, read in place: the caller never writes to the array again. */
    def octets(kind: Int, bytes: Array[Byte]): Key = new Key(kind, bytes.length.toLong, Payload.Octets(bytes))
  }

  /** A key's payload, of one of the kinds a key reads in place. */
  sealed private[RadixIndex] trait Payload {

    /** The payload's byte at `index`, as an unsigned value. */
    def byteAt(index: Long): Int = this match {
      case Payload.Octets(a) => a(index.toInt) & 255
      case Payload.Units(s)  => if ((index & 1L) == 0L) s.charAt((index >>> 1).toInt) >>> 8 else s.charAt((index >>> 1).toInt) & 255
      case Payload.Flag(b)   => if (b) 1 else 0
      case Payload.Empty     => 0
    }
  }

  private[RadixIndex] object Payload {
    case object Empty extends Payload
    final case class Flag(value: Boolean) extends Payload
    final case class Units(text: String) extends Payload
    final case class Octets(bytes: Array[Byte]) extends Payload
  }

  /** Actual byte accesses and branch visits, carried by the production traversal without mutable counters. */
  final case class Work(bytes: Long, branches: Long) {
    def +(other: Work): Work = Work(bytes + other.bytes, branches + other.branches)
  }
  object Work { val Zero: Work = Work(0L, 0L) }

  final case class Insertion(index: RadixIndex, added: Boolean, work: Work)
  val empty: RadixIndex = new RadixIndex(None)

  private sealed trait Node { def representative: Key }
  private final case class Leaf(representative: Key) extends Node
  private final case class Branch(bit: Long, left: Node, right: Node, representative: Key) extends Node
  private def branch(bit: Long, left: Node, right: Node): Branch = Branch(bit, left, right, left.representative)

  private sealed trait Path
  private case object Root extends Path
  private final case class Parent(node: Branch, right: Boolean, rest: Path) extends Path

  @tailrec
  private def rebuild(child: Node, path: Path): Node = path match {
    case Root => child
    case Parent(parent, right, rest) =>
      val next = if (right) branch(parent.bit, parent.left, child) else branch(parent.bit, child, parent.right)
      rebuild(next, rest)
  }

  /** A short probe must not walk a suffix beyond its own end; a representative is available in constant time. */
  @tailrec
  private def leaf(node: Node, key: Key, bytes: Long, branches: Long): (Key, Work) = node match {
    case Leaf(candidate) => (candidate, Work(bytes, branches))
    case b: Branch =>
      if (b.bit >= key.length * 8L) (b.representative, Work(bytes, branches + 1L))
      else leaf(if (key.bitAt(b.bit)) b.right else b.left, key, bytes + 1L, branches + 1L)
  }

  /**
   * The first bit at which `a` and `b` differ, if either has a bit the other lacks or they differ within their common
   * length, and the bytes read finding it: every byte of both up to and including the first that differs. Two keys
   * whose first 9 bytes (the payload's length and the kind) agree have payloads of one length; two arrays of bytes are
   * then compared at once (`Arrays.mismatch`), and two texts a unit at a time, each read in place.
   */
  private[jlvm] def differing(a: Key, b: Key): (Option[Long], Work) = {
    val end = math.min(a.length, b.length)
    @tailrec
    def go(i: Long): (Option[Long], Work) =
      if (i == end) (None, Work(2L * i, 0L))
      else if (i == 9L) payloads(a, b, end)
      else {
        val different = a.byteAt(i) ^ b.byteAt(i)
        if (different == 0) go(i + 1L) else at(a, b, i)
      }
    go(0L)
  }

  /** The bit at which `a` and `b` first differ, given that byte `i` is the first byte that does, and the bytes read. */
  private def at(a: Key, b: Key, i: Long): (Option[Long], Work) =
    (Some(i * 8L + Integer.numberOfLeadingZeros(a.byteAt(i) ^ b.byteAt(i)) - 24L), Work(2L * (i + 1L), 0L))

  /** [[differing]] past two keys' first 9 bytes, which agree, so their payloads are as long: the keys end at `end`. */
  private def payloads(a: Key, b: Key, end: Long): (Option[Long], Work) = {
    val first = (a.payload, b.payload) match {
      case (Payload.Octets(x), Payload.Octets(y)) =>
        val i = java.util.Arrays.mismatch(x, y)
        if (i < 0) -1L else 9L + i
      case (Payload.Units(x), Payload.Units(y)) => unitMismatch(x, y, 0)
      case _                                    => byteMismatch(a, b, 9L, end)
    }
    if (first < 0L) (None, Work(2L * end, 0L)) else at(a, b, first)
  }

  /** The byte of two keys whose payloads are texts of one length at which they first differ, from unit `i` on, or -1. */
  @tailrec
  private def unitMismatch(x: String, y: String, i: Int): Long =
    if (i >= x.length) -1L
    else if (x.charAt(i) == y.charAt(i)) unitMismatch(x, y, i + 1)
    else if ((x.charAt(i) >>> 8) == (y.charAt(i) >>> 8)) 10L + 2L * i
    else 9L + 2L * i

  /** The first byte from `i` on, before `end`, at which two keys differ, or -1. */
  @tailrec
  private def byteMismatch(a: Key, b: Key, i: Long, end: Long): Long =
    if (i >= end) -1L
    else if (a.byteAt(i) == b.byteAt(i)) byteMismatch(a, b, i + 1L, end)
    else i

  @tailrec
  private def insert(
    node:    Node,
    key:     Key,
    bit:     Long,
    path:    Path,
    visited: Long
  ): (Node, Work) = node match {
    case b: Branch if b.bit < bit =>
      val right = key.bitAt(b.bit)
      insert(if (right) b.right else b.left, key, bit, Parent(b, right, path), visited + 1L)
    case _ =>
      val added = Leaf(key)
      val split = if (key.bitAt(bit)) branch(bit, node, added) else branch(bit, added, node)
      (rebuild(split, path), Work(visited + 1L, visited))
  }
}
