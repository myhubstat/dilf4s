package xyz.kd5ujc.core.canonical

import scala.annotation.tailrec
import scala.collection.immutable.{SortedSet, TreeMap, TreeSet}

/**
 * A canonical map's entries: text keys in [[KeyOrder.Default]], only ever compared, never hashed. Outside this file the
 * type is opaque. Its constructors all build in that order (a test's counting order comes only through the
 * package-private builders below), and the tree beneath, with its ordering, is never handed out, so no entries in
 * another order can reach a canonical map.
 */
opaque type CanonicalEntries[+A] = TreeMap[String, A]

/** A set of text keys, in the order of the entries or the parser that made it; opaque like [[CanonicalEntries]]. */
opaque type CanonicalKeys = SortedSet[String]

object CanonicalEntries {

  def empty[A]: CanonicalEntries[A] = TreeMap.empty(using KeyOrder.Default)

  /** The entries of `pairs`, inserted in order; a repeated key is refused, the first repeat in input order. */
  def from[A](pairs: Iterable[(String, A)]): Either[CanonicalError, CanonicalEntries[A]] = from(pairs, KeyOrder.Default)

  /** [[from]] in `keys`'s order: production passes [[KeyOrder.Default]]. */
  private[canonical] def from[A](pairs: Iterable[(String, A)], keys: KeyOrder): Either[CanonicalError, CanonicalEntries[A]] =
    unique(pairs.toList, emptyIn(keys))

  /** No entries, in `keys`'s order: for the package's own seams. */
  private[canonical] def emptyIn[A](keys: KeyOrder): CanonicalEntries[A] = TreeMap.empty(using keys)

  /** `pairs`, each key once, inserted one at a time in input order, in `keys`'s order. */
  private[canonical] def inserted[A](pairs: IterableOnce[(String, A)], keys: KeyOrder): CanonicalEntries[A] =
    TreeMap.from(pairs)(using keys)

  /** `pairs`, each key once, inserted one at a time in input order, in the order of `like`. */
  private[canonical] def insertedLike[A](like: CanonicalEntries[Any], pairs: IterableOnce[(String, A)]): CanonicalEntries[A] =
    TreeMap.from(pairs)(using like.ordering)

  /** The order `e` is in. */
  private[canonical] def ordering(e: CanonicalEntries[Any]): Ordering[String] = e.ordering

  /**
   * The canonical order of encoded keys: the shorter UTF-8 first, then code-point order (`canonical-encoding.md`). Each
   * comparison measures both keys, so a sort measures each key once instead ([[encodedOrdered]]).
   */
  private[canonical] val EncodedKeyOrder: Ordering[String] = Ordering.by[String, Long](Utf16.utf8Length).orElse(CodePointOrder)

  /** A key's UTF-8 length beside it, in [[EncodedKeyOrder]]: a sort measures each key once. */
  private val EncodedSortKey: Ordering[(Long, String)] = Ordering.Tuple2(using Ordering.Long, CodePointOrder)

  @tailrec
  private def unique[A](pairs: List[(String, A)], acc: TreeMap[String, A]): Either[CanonicalError, CanonicalEntries[A]] =
    pairs match {
      case Nil => Right(acc)
      case (k, v) :: rest =>
        val next = acc.updated(k, v)
        if (next.size == acc.size) Left(CanonicalError.DuplicateKey(Preview.of(k))) else unique(rest, next)
    }

  extension [A](e: CanonicalEntries[A]) {
    def get(key:               String): Option[A] = e.get(key)
    def contains(key:          String): Boolean = e.contains(key)
    def getOrElse[B >: A](key: String, default: => B): B = e.getOrElse(key, default)
    def size: Int = e.size
    def isEmpty: Boolean = e.isEmpty
    def nonEmpty: Boolean = e.nonEmpty
    def iterator: Iterator[(String, A)] = e.iterator
    def keysIterator: Iterator[String] = e.keysIterator
    def valuesIterator: Iterator[A] = e.valuesIterator
    // a Vector, not the tree's key set: mapping a set would rebuild it as a hashed one
    def keys: Vector[String] = e.keysIterator.toVector
    def values: Vector[A] = e.valuesIterator.toVector
    def toList: List[(String, A)] = e.toList
    def toVector: Vector[(String, A)] = e.toVector

    /**
     * The entries in code-point order of their keys, the order of their UTF-8 bytes alone: the order JSON writes an
     * object's members in and the JLVM lists them in. Linear in the map's weight, whatever the keys ([[CodePointOrder]]).
     */
    def codePointOrdered: Vector[(String, A)] = CodePointOrder.sorted(e.toVector)

    /**
     * The entries in the canonical order of their encoded keys (the shorter UTF-8 first, then code-point order): the
     * order the canonical encoding writes them in, so the order a reader of an encoded form meets them in. Each key is
     * measured once.
     */
    def encodedOrdered: Vector[(String, A)] =
      e.toVector.map(kv => (Utf16.utf8Length(kv._1), kv)).sortBy { case (n, (k, _)) => (n, k) }(using EncodedSortKey).map(_._2)

    def foldLeft[B](z: B)(op: (B, (String, A)) => B): B = e.foldLeft(z)(op)
    def forall(p:      ((String, A)) => Boolean): Boolean = e.forall(p)
    def exists(p:      ((String, A)) => Boolean): Boolean = e.exists(p)
    def keySet: CanonicalKeys = e.keySet

    /** These entries with `key` set to `value`, in their own order. */
    def updated[B >: A](key: String, value: B): CanonicalEntries[B] = e.updated(key, value)

    /** These entries without `key`, in their own order. */
    def removed(key: String): CanonicalEntries[A] = e - key

    /** These entries, then `that`'s, later keys winning, in these entries' order. */
    def concat[B >: A](that: CanonicalEntries[B]): CanonicalEntries[B] = e ++ that

    /** The entries `p` keeps, in their own order: the same tree, joined where an entry is dropped, no key compared. */
    def filter(p: ((String, A)) => Boolean): CanonicalEntries[A] = e.filter(p)

    /** Each entry's value replaced by `f` of it: the same tree, in its own order, no key compared. */
    private[canonical] def mapped[B](f: A => B): CanonicalEntries[B] = e.transform((_, a) => f(a))
  }
}

object CanonicalKeys {

  def empty: CanonicalKeys = TreeSet.empty(using KeyOrder.Default)

  /** No keys, in `keys`'s order: for the package's own seams. */
  private[canonical] def emptyIn(keys: KeyOrder): CanonicalKeys = TreeSet.empty(using keys)

  /** `keys`, in the order of `like`. */
  private[canonical] def like(like: CanonicalEntries[Any], keys: Iterable[String]): CanonicalKeys =
    TreeSet.from(keys)(using CanonicalEntries.ordering(like))

  /** Whether a key is among `names`, ordered as `like` is: a key set built once, then only compared against. */
  private[canonical] def within(like: CanonicalKeys, names: Iterable[String]): String => Boolean = {
    val set = TreeSet.from(names)(using like.ordering)
    key => set.contains(key)
  }

  extension (k: CanonicalKeys) {
    def contains(key: String): Boolean = k.contains(key)
    def size: Int = k.size
    def isEmpty: Boolean = k.isEmpty
    def iterator: Iterator[String] = k.iterator
    def toList: List[String] = k.toList

    /** These keys and `key`, in their own order. */
    def added(key: String): CanonicalKeys = k + key
  }
}
