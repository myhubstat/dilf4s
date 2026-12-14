package xyz.kd5ujc.core.canonical

import java.nio.charset.StandardCharsets.UTF_8

import cats.syntax.either._

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.CanonicalError._
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.numerics.Ratio

import scodec.bits.ByteVector

/** The dilf4s deterministic CBOR profile (docs/specs/canonical-encoding.md §2). */
object Cbor {

  val DefaultMaxDepth: Int = CanonicalValue.MaxDepth

  /**
   * `n/d` (`d >= 2`, both within [[CanonicalValue.MaxRationalBits]]) if it is in lowest terms: one gcd. A test passes
   * one that counts its calls.
   */
  private[kd5ujc] type LowestTerms = (BigInt, BigInt) => Option[Ratio]

  /** [[LowestTerms]] with one gcd: reducing `n/d` leaves its denominator unchanged exactly when `gcd(n, d) = 1`. */
  private[kd5ujc] val lowestTerms: LowestTerms = (n, d) => Ratio.of(n, d).toOption.filter(_.denominator == d)

  /**
   * How a decoder builds numbers: the one gcd of a rational ([[LowestTerms]]), and a bignum's magnitude from its bytes,
   * built only once its form and width are checked. Production passes [[Numbers.Default]]; a test passes ones that
   * count their calls.
   */
  final private[kd5ujc] case class Numbers(lowestTerms: LowestTerms, magnitude: ByteVector => BigInt)

  private[kd5ujc] object Numbers {
    val Default: Numbers = Numbers(Cbor.lowestTerms, b => BigInt(1, b.toArray))
  }

  private val TwoTo64: BigInt = BigInt(1) << 64
  private val TagPositiveBignum: Int = 2
  private val TagNegativeBignum: Int = 3
  private val TagRational: Int = 30

  // ------------------------------------------------------------------ encoding

  /**
   * The longest encoding [[encode]] builds, in bytes: 2^31 - 9 (`canonical-max-encoded-bytes`), the codec ceiling of
   * every SDK (docs/specs/conformance.md §4), the JVM's largest array (`Int.MaxValue - 8`, the length the JDK's own
   * growable arrays stop at). A longer encoding is refused as [[TooLarge]], never an exception for want of an array
   * (below it, memory may still run out: that is the host's, as for any allocation).
   */
  val MaxEncodedBytes: Int = xyz.kd5ujc.models.limits.CanonicalMaxEncodedBytes

  /**
   * A value whose canonical encoding is longer than a limit: the limit as applied ([[budget]], at most
   * [[MaxEncodedBytes]]), never how far past it the encoding goes (docs/specs/conformance.md §3, the byte budgets'
   * `TooLarge`).
   */
  final case class TooLarge(limit: Int)

  /**
   * No canonical encoding is longer than this many bytes per unit of its value's weight: a head is at most 9 bytes for
   * a node of weight at least 1, a text or byte string adds its length (which its weight counts), and a number of `l`
   * whole limbs takes at most `8 (l + 1)` bytes and its tags' heads, for a weight of at least `1 + l`. The Rust JLVM's
   * `ENCODING_PER_WEIGHT`.
   */
  private[kd5ujc] val EncodingPerWeight: Long = 32L

  /**
   * The canonical encoding of `value`: [[encodeWithin]] at [[MaxEncodedBytes]]. Every value has exactly one, but a
   * value built with shared parts (`[x, x]` nested `k` deep weighs about `2^k`) can encode to far more than it
   * occupies: past the ceiling, that is [[TooLarge]], from the weight alone when the weight is over. The walk recurses
   * at most [[CanonicalValue.MaxDepth]] levels, the depth every value is checked against when it is built
   * (conformance.md §4), two to five frames a level ([[filled]]): within half a normal thread stack at the bound. The
   * result is flat: one array ([[FlatBytes]]), so reading or slicing it never walks a rope.
   */
  def encode(value: CanonicalValue): Either[TooLarge, FlatBytes] = encodeWithin(value, MaxEncodedBytes)

  /**
   * The canonical encoding of `value`, if it is at most `maxBytes` long (a negative limit is 0, and no limit is above
   * [[MaxEncodedBytes]]); past it, [[TooLarge]] with the limit as applied, before a byte is written.
   *
   * O(min(weight, `maxBytes`)): a value's encoding is never shorter than its weight, so a weight over the limit is
   * refused in O(1); a weight within `1 / `[[EncodingPerWeight]] of it cannot encode past it, so the value is written
   * at once; between the two, its length is measured first ([[encodedLength]], O(weight)) and nothing is written
   * unless it fits. So the buffer never holds more than the limit, and a refusal allocates no buffer. The bytes are
   * kept by [[filled]], the one walk every encoding is written by, in place ([[Filling]]): into one array of the length
   * when it is known (measured, or a scalar's), or else of the weight and a little more, which only an encoding with
   * many wide numbers outgrows.
   */
  def encodeWithin(value: CanonicalValue, maxBytes: Long): Either[TooLarge, FlatBytes] =
    fits(value, maxBytes).map(measured => filled(Filling.kept(measured.getOrElse(firstArray(value))), value).ended)

  /** The first array [[encodeWithin]] writes into, unmeasured: a scalar's length, or a container's weight and some. */
  private def firstArray(value: CanonicalValue): Long =
    value match {
      case scalar: CanonicalValue.Scalar => scalarLength(scalar)
      case _                             => value.weight + Filling.Slack
    }

  /**
   * The length of `value`'s canonical encoding, if it is at most `maxBytes`, measured without encoding it, with the
   * bounds and the refusal of [[encodeWithin]].
   */
  def encodedLengthWithin(value: CanonicalValue, maxBytes: Long): Either[TooLarge, Long] = {
    val max = budget(maxBytes)
    if (value.weight > max) TooLarge(max).asLeft
    else {
      val length = encodedLength(value)
      Either.cond(length <= max, length, TooLarge(max))
    }
  }

  /**
   * The byte `prefix`, then `value`'s encoding, if the two are at most `maxBytes` long (as applied, [[budget]]), with the
   * bounds of [[encodeWithin]], whose walk writes it: the encoding is budgeted a byte short, for the prefix, and past
   * that, [[TooLarge]] with the limit as applied to the whole, before a byte is written, the prefix included. So the
   * output never outgrows [[MaxEncodedBytes]].
   */
  private[kd5ujc] def encodeAfter(prefix: Int, value: CanonicalValue, maxBytes: Long): Either[TooLarge, FlatBytes] = {
    val max = budget(maxBytes)
    fits(value, max - 1L).bimap(
      _ => TooLarge(max),
      measured => filled(Filling.kept(1L + measured.getOrElse(firstArray(value))).byte(prefix), value).ended
    )
  }

  /**
   * Whether `value`'s encoding is at most `maxBytes` long (as applied): from the weight alone when it is over the limit
   * (O(1)) or within `1 / `[[EncodingPerWeight]] of it, and otherwise measured ([[encodedLength]], O(weight)), when the
   * length it returns is known.
   */
  private def fits(value: CanonicalValue, maxBytes: Long): Either[TooLarge, Option[Long]] = {
    val max = budget(maxBytes)
    if (value.weight <= max / EncodingPerWeight) None.asRight else encodedLengthWithin(value, max).map(Some(_))
  }

  /** A caller's limit as it is applied: from 0 to [[MaxEncodedBytes]], which an `Int` holds. */
  private[kd5ujc] def budget(maxBytes: Long): Int = maxBytes.max(0L).min(MaxEncodedBytes).toInt

  /**
   * The encoding of `value`, not yet built: [[sourceWithin]] at [[MaxEncodedBytes]], the ceiling [[encode]] builds
   * within, so a hash and a buffer refuse the same values. Into a hash it is absorbed as [[filled]] writes it, a window
   * at a time, and never held whole (`Hasher.digestOf`).
   */
  def source(value: CanonicalValue): Either[TooLarge, ByteSource] = sourceWithin(value, MaxEncodedBytes)

  /**
   * [[source]], if the encoding is at most `maxBytes` long, with the bounds and refusal of [[encodeWithin]]: checked
   * before the source exists, so a refused value is never hashed, not even in part.
   */
  def sourceWithin(value: CanonicalValue, maxBytes: Long): Either[TooLarge, ByteSource] =
    fits(value, maxBytes).map(_ => ByteSource.encoding(value))

  /**
   * The encoding of one of this library's own fixed-shape records (a trie node: a segment of at most the longest key's
   * bits and three digests), whose length its shape bounds far within [[MaxEncodedBytes]]: never a caller's value,
   * which goes through [[source]].
   */
  private[kd5ujc] def recordSource(value: CanonicalValue): ByteSource = ByteSource.encoding(value)

  /**
   * The canonical encoding of `v`, written into `f`: the one walk every encoding is written by, whether its bytes are
   * kept ([[encodeWithin]]) or absorbed into a hash ([[source]]), as `f`'s mode says. Each write is a call on that one
   * final class, and each test a class test on the concrete value classes, so no call here dispatches on the kinds of
   * value or of mode the process has met elsewhere: its speed per byte does not depend on what else the process has
   * encoded or hashed. It allocates no frame per node. What it does allocate: an iterator for an array of more than
   * [[ReadByIndex]] elements, an iterator and a pair per entry for a map of one or two entries, the arrays
   * [[Entries.read]] fills for a larger map, and for one it puts in order [[byLength]]'s (and a sorted copy of the
   * entries when their UTF-16 order is not their code points'), a bignum's magnitude bytes, and what [[Filling]] takes
   * when an array fills.
   *
   * Only a container descends, and a container's children are written by a tail-recursive loop, so the walk holds two
   * to five frames a level: two through an array of at most [[ReadByIndex]] elements, whose loop ([[filledAt]]) enters
   * such an array itself ([[element]]); three through a larger one ([[element]], [[filled]], [[filledFrom]]); four
   * through a map of up to two entries or one already in encoded-key order; five, the most, through a larger map put in
   * order ([[filled]], [[filledMap]], [[filledSorted]], [[filledIndexed]], [[filledEntry]]). That is at most
   * [[CanonicalValue.MaxDepth]] levels, which every value is checked against when it is built (conformance.md §4);
   * `EncodeWithinStackSuite` writes each way at the bound, in each mode, on half a normal stack. An explicit stack would
   * allocate a frame for every container with children.
   */
  private[canonical] def filled[R](f: Filling[R], v: CanonicalValue): Filling[R] =
    v match {
      case a: CArray =>
        val opened = f.head(4, a.values.size.toLong)
        if (a.values.size <= ReadByIndex) filledAt(opened, a.values, 0) else filledFrom(opened, a.values.iterator)
      case m: CMap => filledMap(f, m)
      case CInt(n) => filledInteger(f, n)
      case r: CRational =>
        filledInteger(filledInteger(f.head(6, TagRational.toLong).head(4, 2L), r.value.numerator), r.value.denominator)
      case t: CText  => Filling.utf8(f.head(3, t.weight - 1), t.value, 0) // a text weighs 1 plus its UTF-8 length
      case CBytes(b) => Filling.bytes(f.head(2, b.size), b, 0L)
      case CBool(b)  => f.byte(if (b) 0xf5 else 0xf4)
      case CNull     => f.byte(0xf6)
    }

  /**
   * The most elements an array is read by index: one flat array inside its `Vector`. A larger one is read by its
   * iterator, which takes each leaf array in turn instead of descending the tree for every element.
   */
  final private val ReadByIndex = 32

  /** An array's elements from position `i` on. */
  @tailrec
  private def filledAt[R](f: Filling[R], vs: Vector[CanonicalValue], i: Int): Filling[R] =
    if (i >= vs.size) f else filledAt(element(f, vs(i)), vs, i + 1)

  /** The rest of an array's elements. */
  @tailrec
  private def filledFrom[R](f: Filling[R], vs: Iterator[CanonicalValue]): Filling[R] =
    if (!vs.hasNext) f else filledFrom(element(f, vs.next()), vs)

  /** An array's element: the commonest, an array read by index and an integer within 64 bits, here; any other by [[filled]]. */
  private def element[R](f: Filling[R], v: CanonicalValue): Filling[R] =
    v match {
      case a: CArray if a.values.size <= ReadByIndex => filledAt(f.head(4, a.values.size.toLong), a.values, 0)
      case i: CInt if i.value.isValidLong            => filledLong(f, i.value.toLong)
      case _                                         => filled(f, v)
    }

  /**
   * A map's head, then its entries in encoded-key order ([[keyBefore]]), each key measured once. One or two entries are
   * read and put in order as they are written, and more are read into arrays in one pass, then written in the map's own
   * order when that is encoded-key order (keys of one length, or of lengths that grow as the keys do) and otherwise
   * in that order found in time linear in the map's weight ([[filledSorted]]). A map's keys are read before any of its
   * values is written, so a map nested in another is written once whatever either's order.
   */
  private def filledMap[R](f: Filling[R], m: CMap): Filling[R] = {
    val n = m.entries.size
    val opened = f.head(5, n.toLong)
    if (n > 2) {
      val read = Entries.read(m, n)
      if (read.inEncodedOrder) filledEntries(opened, read, 0) else filledSorted(opened, read)
    } else filledFew(opened, m.entries.iterator)
  }

  /** The one or two entries `entries` holds, or none, in encoded-key order. */
  private def filledFew[R](f: Filling[R], entries: Iterator[(String, CanonicalValue)]): Filling[R] =
    if (!entries.hasNext) f
    else {
      val (k, v) = entries.next()
      val kn = Utf16.utf8Length(k)
      if (!entries.hasNext) filledEntry(f, k, kn, v)
      else {
        val (l, w) = entries.next()
        val ln = Utf16.utf8Length(l)
        if (keyBefore(k, kn, l, ln)) filledEntry(filledEntry(f, k, kn, v), l, ln, w)
        else filledEntry(filledEntry(f, l, ln, w), k, kn, v)
      }
    }

  /** One entry: its key's head and UTF-8, then its value. */
  private def filledEntry[R](f: Filling[R], key: String, length: Long, value: CanonicalValue): Filling[R] =
    filled(Filling.utf8(f.head(3, length), key, 0), value)

  /**
   * A map's entries read into arrays, each key with its UTF-8 length, in the map's own order (its keys' UTF-16 order) or
   * in code-point order.
   *
   * @param inCodePoints
   *   whether the entries are known to be in code-point order of their keys, without comparing them
   */
  final private class Entries private (
    val keys:         Array[String],
    val values:       Array[CanonicalValue],
    val lengths:      Array[Long],
    val inCodePoints: Boolean
  ) {

    /**
     * Whether the entries are in encoded-key order. Keys in code-point order, distinct, are when their lengths never
     * fall ([[keyBefore]]), and are known to be from the lengths alone; others are compared each with the one before.
     */
    def inEncodedOrder: Boolean = if (inCodePoints) lengthsRise(1) else encodedFrom(1)

    /** Whether the keys from position `i - 1` on are in code-point order, each compared with the one before. */
    @tailrec
    def inCodePointsFrom(i: Int): Boolean =
      i >= keys.length || (codePointCompare(keys(i - 1), keys(i)) < 0 && inCodePointsFrom(i + 1))

    @tailrec
    private def lengthsRise(i: Int): Boolean = i >= lengths.length || (lengths(i - 1) <= lengths(i) && lengthsRise(i + 1))

    @tailrec
    private def encodedFrom(i: Int): Boolean =
      i >= keys.length || (keyBefore(keys(i - 1), lengths(i - 1), keys(i), lengths(i)) && encodedFrom(i + 1))
  }

  private object Entries {

    /**
     * The `n` entries of `m`, its keys and values read in step, in its order: its keys' UTF-16 order, which is their
     * code-point order unless a key holds a surrogate and a key a unit in U+E000..U+FFFF, the only units those orders
     * rank apart. Keys all ASCII, as their lengths show, hold neither, and are not read again to know it.
     */
    def read(m: CMap, n: Int): Entries = {
      val (keys, values, lengths) = (new Array[String](n), new Array[CanonicalValue](n), new Array[Long](n))
      def orders = !(keys.exists(holds(_, 0xd800, 0xdfff, 0)) && keys.exists(holds(_, 0xe000, 0xffff, 0)))
      @tailrec
      def from(ks: Iterator[String], vs: Iterator[CanonicalValue], i: Int, ascii: Boolean): Entries =
        if (i >= n) new Entries(keys, values, lengths, ascii || orders)
        else {
          val k = ks.next()
          val length = Utf16.utf8Length(k)
          keys(i) = k
          values(i) = vs.next()
          lengths(i) = length
          from(ks, vs, i + 1, ascii && length == k.length)
        }
      from(m.entries.keysIterator, m.entries.valuesIterator, 0, ascii = true)
    }

    /** Entries in the order given, code-point order, each key measured. */
    def of(entries: Vector[(String, CanonicalValue)]): Entries =
      new Entries(
        entries.map(_._1).toArray,
        entries.map(_._2).toArray,
        entries.map(e => Utf16.utf8Length(e._1)).toArray,
        inCodePoints = true
      )
  }

  /** Whether `s` holds a unit in `from..to` at position `i` or after it. */
  @tailrec
  private def holds(s: String, from: Int, to: Int, i: Int): Boolean =
    i < s.length && ((s.charAt(i) >= from && s.charAt(i) <= to) || holds(s, from, to, i + 1))

  /** The entries from position `i` on, in the order they are read. */
  @tailrec
  private def filledEntries[R](f: Filling[R], e: Entries, i: Int): Filling[R] =
    if (i >= e.keys.length) f else filledEntries(filledEntry(f, e.keys(i), e.lengths(i), e.values(i)), e, i + 1)

  /**
   * Entries in encoded-key order, read from a map whose own order is not that. The order is found in time linear in the
   * map's weight, whatever the keys: code-point order first (the map's own unless a surrogate meets a unit in
   * U+E000..U+FFFF at two neighbours' first difference, and otherwise [[CodePointOrder.sorted]]), then a stable sort by
   * UTF-8 length ([[byLength]]), which keeps keys of one length in code-point order: [[keyBefore]]'s order.
   */
  private def filledSorted[R](f: Filling[R], read: Entries): Filling[R] = {
    val e =
      if (read.inCodePoints || read.inCodePointsFrom(1)) read
      else Entries.of(CodePointOrder.sorted(read.keys.toVector.zip(read.values.toVector)))
    filledIndexed(f, e, byLength(e.lengths), 0)
  }

  /** The entries at the positions `order` holds from its position `i` on. */
  @tailrec
  private def filledIndexed[R](f: Filling[R], e: Entries, order: Array[Int], i: Int): Filling[R] =
    if (i >= order.length) f
    else {
      val at = order(i)
      filledIndexed(filledEntry(f, e.keys(at), e.lengths(at), e.values(at)), e, order, i + 1)
    }

  /**
   * The positions of `lengths`, stably sorted by length. A few are sorted by insertion; more by a least-significant-digit
   * radix sort, a byte of the lengths a pass, as many passes as the longest has bytes (at most 4: a key is shorter than
   * [[MaxEncodedBytes]]), each of which counts and places every position once. Either compares lengths only, never
   * keys, and the radix sort is linear in the number of keys.
   */
  private def byLength(lengths: Array[Long]): Array[Int] = {
    val order = Array.range(0, lengths.length)
    if (lengths.length <= InsertionSorted) inserted(lengths, order, 1)
    else {
      val longest = longestOf(lengths, 0, 0L)
      @tailrec
      def passes(order: Array[Int], shift: Int): Array[Int] =
        if (shift > 0 && (longest >>> shift) == 0L) order else passes(radixPass(lengths, order, shift), shift + 8)
      passes(order, 0)
    }
  }

  @tailrec
  private def longestOf(lengths: Array[Long], i: Int, longest: Long): Long =
    if (i >= lengths.length) longest else longestOf(lengths, i + 1, math.max(longest, lengths(i)))

  /** The most keys [[byLength]] sorts by insertion. */
  final private val InsertionSorted = 16

  /** `order` with its positions from `i` on inserted, each after every earlier one whose length is no greater. */
  @tailrec
  private def inserted(lengths: Array[Long], order: Array[Int], i: Int): Array[Int] =
    if (i >= order.length) order
    else {
      shifted(lengths, order, order(i), i)
      inserted(lengths, order, i + 1)
    }

  /** Moves the positions before `j` whose lengths are greater than `at`'s one place on, and puts `at` before them. */
  @tailrec
  private def shifted(lengths: Array[Long], order: Array[Int], at: Int, j: Int): Unit =
    if (j > 0 && lengths(order(j - 1)) > lengths(at)) {
      order(j) = order(j - 1)
      shifted(lengths, order, at, j - 1)
    } else order(j) = at

  /** `order` stably sorted by the byte of each length at `shift`: every position counted, then each placed in turn. */
  private def radixPass(lengths: Array[Long], order: Array[Int], shift: Int): Array[Int] = {
    def digit(i: Int): Int = ((lengths(i) >>> shift) & 0xff).toInt
    // starts(d + 1) counts digit d, then starts(d) is where digit d's next position goes
    val starts = new Array[Int](257)
    @tailrec
    def count(i: Int): Unit = if (i < order.length) { starts(digit(order(i)) + 1) += 1; count(i + 1) }
    @tailrec
    def sum(d: Int): Unit = if (d <= 256) { starts(d) += starts(d - 1); sum(d + 1) }
    val out = new Array[Int](order.length)
    @tailrec
    def place(i: Int): Array[Int] =
      if (i >= order.length) out
      else {
        val d = digit(order(i))
        out(starts(d)) = order(i)
        starts(d) += 1
        place(i + 1)
      }
    count(0)
    sum(1)
    place(0)
  }

  /**
   * An integer: its head, of major type 0 for a nonnegative one and 1 for a negative one, if its magnitude is below
   * 2^64, and otherwise a bignum ([[filledBignum]]). One held as a `Long` is told by `isValidLong`, a field test for
   * it, small enough to compile into its caller whatever else the process has run (`bitLength` is not, once the process
   * has met many kinds of value). A wider one, which `isValidLong` compares with `Long.MinValue` once, is ranged by its
   * bit length: a magnitude below 2^64 has at most 64 bits. A head's argument is read as an unsigned 64-bit number, so
   * `BigInt.toLong` of a magnitude below 2^64 keeps exactly its bits.
   */
  private def filledInteger[R](f: Filling[R], n: BigInt): Filling[R] =
    if (n.isValidLong) filledLong(f, n.toLong)
    else if (n.signum >= 0) { if (n.bitLength == 64) f.head(0, n.toLong) else filledBignum(f, TagPositiveBignum, n) }
    else {
      val m = -1 - n
      if (m.bitLength <= 64) f.head(1, m.toLong) else filledBignum(f, TagNegativeBignum, m)
    }

  /** An integer within a `Long`: its head, of major type 0 for a nonnegative one and 1 for a negative one. */
  private def filledLong[R](f: Filling[R], n: Long): Filling[R] = if (n >= 0) f.head(0, n) else f.head(1, -1L - n)

  /** A bignum: its tag, then a positive magnitude's big-endian bytes as a byte string, without the sign byte it may carry. */
  private def filledBignum[R](f: Filling[R], tag: Int, magnitude: BigInt): Filling[R] = {
    val bytes = magnitude.toByteArray
    val from = if (bytes(0) == 0) 1 else 0
    Filling.array(f.head(6, tag.toLong).head(2, (bytes.length - from).toLong), bytes, from)
  }

  /**
   * A container whose children [[measured]] visits: an array, a map's values, or the value it starts from, as the only
   * child of a container that has no bytes of its own.
   */
  private type Container = Root | CArray | Values
  final private case class Root(value: CanonicalValue)
  final private case class Values(values: Vector[CanonicalValue])

  private def size(c: Container): Int =
    c match {
      case a: CArray      => a.values.size
      case Values(values) => values.size
      case Root(_)        => 1
    }

  private def child(c: Container, i: Int): CanonicalValue =
    c match {
      case a: CArray      => a.values(i)
      case Values(values) => values(i)
      case Root(value)    => value
    }

  /**
   * `encode(value).size`, without building the encoding: one stack-safe pass over the value, saturating at
   * `Long.MaxValue`. Its cost is the value's [[CanonicalValue.weight]], which counts shared sub-values every time, so
   * bound the weight first. The length is at least the weight: every node has a head, text and byte strings add their
   * length, and an integer of `b` bits takes at least `1 + b/64` bytes.
   */
  def encodedLength(value: CanonicalValue): Long = measured(Root(value), 0, Nil, Nil, 0, Nil, 0L)

  /**
   * How many containers of one depth [[measured]] takes together: enough that their children are read side by side,
   * few enough that a group's paths stay within what a core tracks at once.
   */
  private val Lockstep: Int = 16

  /**
   * An array or a map with children that [[measured]] has met and not yet read. A map is kept as it is, and its values
   * are listed only when it is read ([[opened]]), so the maps waiting hold no copies, however often one map repeats.
   */
  private type Met = CArray | CMap

  /**
   * Where [[measured]] left a group to read the full group gathered from it: container `c`'s child `i` next, then the
   * rest of its group. At most one is kept per depth, so what waits is bounded by the depth, not by any width.
   */
  final private case class Paused(c: Container, i: Int, group: List[Met])

  /** A met container as [[measured]] reads it: an array's items, or a map's values in the map's own order. */
  private def opened(m: Met): Container =
    m match {
      case a: CArray => a
      case m: CMap   => Values(m.entries.values)
    }

  /**
   * The measure, in groups of up to [[Lockstep]] containers of one depth, each group's children read in turn: a scalar
   * or an empty container is measured where it is met, and a container with children joins the next group, its head
   * (and a map's keys) measured as it does. A next group read in full is read at once, and the group it was gathered
   * from resumes after it; one gathered in part is read once its group is done. The length does not depend on the
   * order, so the walk need not follow the encoding's: it reads the nodes of a group's subtrees side by side, which a
   * depth-first walk reads one path at a time. A value built (or copied by a collection) a level at a time lies with
   * each level's nodes together, where a depth-first walk takes a cache miss at every node of a deep path and a group
   * takes one per line.
   *
   * @param c
   *   the container being read, whose child `i` is next
   * @param group
   *   the rest of `c`'s group
   * @param next
   *   the containers gathered for the next group, `gathered` of them (fewer than [[Lockstep]])
   * @param paused
   *   the groups left to read a full group, the deepest first
   */
  @tailrec
  private def measured(
    c:        Container,
    i:        Int,
    group:    List[Met],
    next:     List[Met],
    gathered: Int,
    paused:   List[Paused],
    acc:      Long
  ): Long =
    if (i < size(c))
      child(c, i) match {
        case a: CArray if a.values.isEmpty => measured(c, i + 1, group, next, gathered, paused, Weight.add(acc, 1L)) // []
        case m: CMap if m.entries.isEmpty  => measured(c, i + 1, group, next, gathered, paused, Weight.add(acc, 1L)) // {}
        case m: Met =>
          val length = Weight.add(acc, metLength(m))
          if (gathered + 1 < Lockstep) measured(c, i + 1, group, m :: next, gathered + 1, paused, length)
          else measured(opened(m), 0, next, Nil, 0, Paused(c, i + 1, group) :: paused, length)
        case s: CanonicalValue.Scalar => measured(c, i + 1, group, next, gathered, paused, Weight.add(acc, scalarLength(s)))
      }
    else
      group match {
        case g :: rest => measured(opened(g), 0, rest, next, gathered, paused, acc)
        case Nil       =>
          // the group is read: the next one gathered from it, if any, and otherwise the group left last
          next match {
            case g :: rest => measured(opened(g), 0, rest, Nil, 0, paused, acc)
            case Nil =>
              paused match {
                case Paused(up, j, rest) :: more => measured(up, j, rest, Nil, 0, more, acc)
                case Nil                         => acc
              }
          }
      }

  /** A container's own bytes, without its children's: its head, and a map's keys with theirs. */
  private def metLength(m: Met): Long =
    m match {
      case a: CArray => headLength(a.values.size.toLong)
      case m: CMap   => m.entries.keysIterator.foldLeft(headLength(m.entries.size.toLong))((n, k) => Weight.add(n, textLength(k)))
    }

  private def scalarLength(v: CanonicalValue.Scalar): Long =
    v match {
      case CInt(n) => integerLength(n)
      case r: CRational =>
        headLength(TagRational.toLong) + headLength(2L) + integerLength(r.value.numerator) + integerLength(r.value.denominator)
      case t: CText  => headLength(t.weight - 1) + t.weight - 1 // a text weighs 1 plus its UTF-8 length
      case CBytes(b) => Weight.add(headLength(b.size), b.size)
      case CNull     => 1L
      case CBool(_)  => 1L
    }

  private def textLength(s: String): Long = {
    val n = Utf16.utf8Length(s)
    Weight.add(headLength(n), n)
  }

  private def integerLength(n: BigInt): Long = {
    val m = if (n.signum >= 0) n else -1 - n
    if (m.isValidLong) headLength(m.toLong)
    else if (m < TwoTo64) 9L
    else {
      val bytes = (m.bitLength + 7) / 8
      1L + headLength(bytes.toLong) + bytes
    }
  }

  /**
   * Whether an array of `n` elements can be encoded within [[MaxEncodedBytes]]: its head and at least a byte for each
   * element (Rust's `shortest_fits`, TypeScript's `arrayFits`).
   */
  private[canonical] def arrayFits(n: Long): Boolean = n <= MaxEncodedBytes - headLength(n)

  /** The length of a head's encoding ([[Filling.head]]), for `0 <= argument < 2^63`. */
  private def headLength(argument: Long): Long =
    if (argument < 24) 1L
    else if (argument < 0x100) 2L
    else if (argument < 0x10000) 3L
    else if (argument < (1L << 32)) 5L
    else 9L

  /**
   * Whether key `a`, of UTF-8 length `an`, encodes before key `b`, of `bn`, bytewise (RFC 8949 §4.2.1), from their
   * UTF-8 lengths alone and their code points: a key's head grows with its length, so a shorter key sorts first; keys
   * of one length have one head, and their UTF-8 bytes order as their code points.
   */
  private def keyBefore(a: String, an: Long, b: String, bn: Long): Boolean = an < bn || (an == bn && codePointCompare(a, b) < 0)

  /**
   * Code-point order of two strings, read as UTF-16 units: a surrogate (a code point past U+FFFF) sorts after every
   * unit from U+E000 up, which UTF-16 order would put after it.
   */
  private[canonical] def codePointCompare(a: String, b: String): Int = {
    def rank(c: Char): Int = if (c >= 0xe000) c - 0x800 else if (c >= 0xd800) c + 0x2000 else c.toInt
    @tailrec
    def go(i: Int): Int =
      if (i >= a.length || i >= b.length) Integer.compare(a.length, b.length)
      else if (a.charAt(i) == b.charAt(i)) go(i + 1)
      else Integer.compare(rank(a.charAt(i)), rank(b.charAt(i)))
    go(0)
  }

  /** Unsigned bytewise lexicographic order (RFC 8949 §4.2.1). */
  def compareBytes(a: ByteVector, b: ByteVector): Int = {
    @tailrec
    def go(i: Long): Int =
      if (i >= a.size || i >= b.size) a.size.compare(b.size)
      else {
        val (x, y) = (a(i) & 0xff, b(i) & 0xff)
        if (x != y) x.compare(y) else go(i + 1)
      }
    go(0)
  }

  // ------------------------------------------------------------------ decoding

  /**
   * Strict decoder: accepts exactly the canonical encodings, so `decode(b).map(encode) == Right(b)` whenever it
   * succeeds. An explicit frame stack bounds nesting by `maxDepth` (a negative one is 0, and none is above
   * [[CanonicalValue.MaxDepth]]) instead of the JVM call stack. The input is made
   * flat once on entry ([[FlatBytes]]: O(1) when it already is, one copy otherwise), so every byte string decoded from
   * it is a view of that one array, and every read of the input is O(1).
   */
  def decode(bytes: ByteVector, maxDepth: Int = DefaultMaxDepth): Either[CanonicalError, CanonicalValue] =
    decode(bytes, maxDepth, KeyOrder.Default)

  /** [[decode]] building maps in `keys`'s order: production passes [[KeyOrder.Default]]. */
  private[canonical] def decode(bytes: ByteVector, maxDepth: Int, keys: KeyOrder): Either[CanonicalError, CanonicalValue] =
    decode(bytes, maxDepth, keys, Numbers.Default)

  /** [[decode]] building numbers with `numbers`: production passes [[Numbers.Default]]. */
  private[canonical] def decode(
    bytes:    ByteVector,
    maxDepth: Int,
    keys:     KeyOrder,
    numbers:  Numbers
  ): Either[CanonicalError, CanonicalValue] =
    Metered.unlimited(decodeMetered(bytes, maxDepth, keys, numbers, Allowance.Unlimited, ()))

  /**
   * [[decode]], taking each non-integer rational's charge ([[InputCharge.Rational]]) from `left` once its shape is
   * checked and before its gcd: the first charge `allowance` refuses stops the read there, and a refusal of the input
   * keeps what the charges before it left (docs/specs/jlvm.md §7, "Inputs and results").
   */
  def decodeMetered[A, S](bytes: ByteVector, maxDepth: Int, allowance: Allowance[A, S], left: A): Metered[S, A, CanonicalValue] =
    decodeMetered(bytes, maxDepth, KeyOrder.Default, Numbers.Default, allowance, left)

  private[canonical] def decodeMetered[A, S](
    bytes:     ByteVector,
    maxDepth:  Int,
    keys:      KeyOrder,
    numbers:   Numbers,
    allowance: Allowance[A, S],
    left:      A
  ): Metered[S, A, CanonicalValue] =
    run(FlatBytes(bytes), math.max(0, math.min(maxDepth, CanonicalValue.MaxDepth)), keys, numbers, allowance, Read(0L, Nil, 0), left)

  sealed private trait Frame
  final private case class ArrayFrame(remaining: Long, acc: Vector[CanonicalValue]) extends Frame
  final private case class MapFrame(
    remaining:  Long,
    acc:        Vector[(CText, CanonicalValue)],
    lastKey:    Option[ByteVector],
    pendingKey: Option[(CText, ByteVector)]
  ) extends Frame

  sealed private trait Step
  final private case class Read(pos: Long, stack: List[Frame], depth: Int) extends Step

  /**
   * A complete value encoded at `start..end`. A closed container's start is not tracked: it is delivered with its end
   * for both, which is where a container met as a map key is refused, as the other implementations do.
   */
  final private case class Deliver(value: CanonicalValue, start: Long, end: Long, stack: List[Frame], depth: Int) extends Step

  sealed private trait Item
  final private case class Scalar(value: CanonicalValue, end: Long) extends Item

  /**
   * A rational whose shape has been checked, not yet its lowest terms: its parts, their encoded widths
   * ([[InputCharge.Rational]]), where it starts and where it ends.
   */
  final private case class Fraction(numerator: Part, denominator: Part, pos: Long, end: Long) extends Item

  /** A rational's numerator or denominator, its encoded width and where it ends. */
  final private case class Part(value: BigInt, width: Long, end: Long)
  final private case class OpenArray(count: Long, end: Long) extends Item
  final private case class OpenMap(count: Long, end: Long) extends Item

  final private case class Head(major: Int, argument: BigInt, end: Long)

  @tailrec
  private def run[A, S](
    in:        ByteVector,
    maxDepth:  Int,
    keys:      KeyOrder,
    numbers:   Numbers,
    allowance: Allowance[A, S],
    step:      Step,
    left:      A
  ): Metered[S, A, CanonicalValue] =
    step match {
      case Read(pos, stack, depth) =>
        readItem(in, pos, numbers) match {
          case Left(e)                        => Metered.Refused(e, left)
          case Right(Scalar(v, end))          => run(in, maxDepth, keys, numbers, allowance, Deliver(v, pos, end, stack, depth), left)
          case Right(Fraction(n, d, at, end)) =>
            // the charge before the gcd, and the gcd's refusal after it (docs/specs/jlvm.md §7)
            allowance.take(left, InputCharge.Rational(n.width, d.width)) match {
              case Left(stop) => Metered.Exhausted(stop)
              case Right(now) =>
                numbers
                  .lowestTerms(n.value, d.value)
                  .toRight(NonCanonical(at, NonCanonicalReason.RationalNotReduced))
                  .flatMap(CanonicalValue.number) match {
                  case Right(v) => run(in, maxDepth, keys, numbers, allowance, Deliver(v, pos, end, stack, depth), now)
                  case Left(e)  => Metered.Refused(e, now)
                }
            }
          case Right(_) if depth >= maxDepth => Metered.Refused(DepthExceeded(maxDepth), left) // an empty array or map is one level too
          case Right(OpenArray(0L, end)) => run(in, maxDepth, keys, numbers, allowance, Deliver(EmptyArray, pos, end, stack, depth), left)
          case Right(OpenMap(0L, end))   => run(in, maxDepth, keys, numbers, allowance, Deliver(EmptyMap, pos, end, stack, depth), left)
          case Right(OpenArray(n, end)) =>
            run(in, maxDepth, keys, numbers, allowance, Read(end, ArrayFrame(n, Vector.empty) :: stack, depth + 1), left)
          case Right(OpenMap(n, end)) =>
            run(in, maxDepth, keys, numbers, allowance, Read(end, MapFrame(n, Vector.empty, None, None) :: stack, depth + 1), left)
        }

      case Deliver(v, _, end, Nil, _) =>
        if (end == in.size) Metered.Read(v, left) else Metered.Refused(TrailingBytes(end), left)

      case Deliver(v, _, end, ArrayFrame(remaining, acc) :: rest, depth) =>
        if (remaining == 1)
          run(in, maxDepth, keys, numbers, allowance, Deliver(CanonicalValue.decodedArray(acc :+ v), end, end, rest, depth - 1), left)
        else run(in, maxDepth, keys, numbers, allowance, Read(end, ArrayFrame(remaining - 1, acc :+ v) :: rest, depth), left)

      case Deliver(key: CText, start, end, MapFrame(remaining, acc, lastKey, None) :: rest, depth) =>
        val keyBytes = in.slice(start, end)
        if (lastKey.exists(compareBytes(_, keyBytes) >= 0))
          Metered.Refused(NonCanonical(start, NonCanonicalReason.KeyOrder), left)
        else
          run(
            in,
            maxDepth,
            keys,
            numbers,
            allowance,
            Read(end, MapFrame(remaining, acc, lastKey, Some((key, keyBytes))) :: rest, depth),
            left
          )

      case Deliver(_, start, _, MapFrame(_, _, _, None) :: _, _) =>
        Metered.Refused(Unsupported(start, UnsupportedItem.NonTextKey), left)

      case Deliver(CNull, start, _, MapFrame(_, _, _, Some(_)) :: _, _) =>
        Metered.Refused(NonCanonical(start, NonCanonicalReason.NullMapValue), left)

      case Deliver(v, _, end, MapFrame(remaining, acc, _, Some((key, keyBytes))) :: rest, depth) =>
        if (remaining == 1)
          run(
            in,
            maxDepth,
            keys,
            numbers,
            allowance,
            Deliver(CanonicalValue.decodedMap(acc :+ (key -> v), keys), end, end, rest, depth - 1),
            left
          )
        else
          run(
            in,
            maxDepth,
            keys,
            numbers,
            allowance,
            Read(end, MapFrame(remaining - 1, acc :+ (key -> v), Some(keyBytes), None) :: rest, depth),
            left
          )
    }

  private def readItem(in: ByteVector, pos: Long, numbers: Numbers): Either[CanonicalError, Item] =
    readHead(in, pos).flatMap {
      case Head(0, n, end) => CanonicalValue.int(n).map(Scalar(_, end))
      case Head(1, n, end) => CanonicalValue.int(-1 - n).map(Scalar(_, end))
      case Head(2, n, end) => readSpan(in, end, n).map { case (b, e) => Scalar(CBytes(b), e) }
      case Head(3, n, end) => readText(in, end, n).map { case (t, e) => Scalar(t, e) }
      case Head(4, n, end) => count(in, end, n, 1).map(OpenArray(_, end))
      case Head(5, n, end) => count(in, end, n, 2).map(OpenMap(_, end))
      case Head(6, t, end) => readTagged(in, pos, t, end, numbers)
      case Head(_, n, end) =>
        n.toInt match {
          case 20 => Scalar(False, end).asRight
          case 21 => Scalar(True, end).asRight
          case 22 => Scalar(CNull, end).asRight
          case s  => Unsupported(pos, UnsupportedItem.SimpleValue(s)).asLeft
        }
    }

  private def readHead(in: ByteVector, pos: Long): Either[CanonicalError, Head] =
    byteAt(in, pos).flatMap { initial =>
      val (major, info) = (initial >>> 5, initial & 0x1f)
      def sized(len: Int, minimum: BigInt): Either[CanonicalError, Head] =
        readSpan(in, pos + 1, BigInt(len)).flatMap {
          case (b, end) =>
            val n = BigInt(1, b.toArray)
            Either.cond(n >= minimum, Head(major, n, end), NonCanonical(pos, NonCanonicalReason.NonShortestArgument))
        }
      if (info < 24) Head(major, BigInt(info), pos + 1).asRight
      else if (major == 7) Unsupported(pos, UnsupportedItem.FloatOrSimple(info)).asLeft
      else
        info match {
          case 24 => sized(1, 24)
          case 25 => sized(2, 0x100)
          case 26 => sized(4, 0x10000)
          case 27 => sized(8, BigInt(1) << 32)
          case 31 => Unsupported(pos, UnsupportedItem.IndefiniteLength).asLeft
          case _  => Unsupported(pos, UnsupportedItem.ReservedInfo(info)).asLeft
        }
    }

  private def readTagged(in: ByteVector, pos: Long, tag: BigInt, end: Long, numbers: Numbers): Either[CanonicalError, Item] =
    tag.toInt match {
      case TagPositiveBignum | TagNegativeBignum if tag.isValidInt =>
        val tooWide = IntegerTooWide(CanonicalValue.MaxIntegerBits)
        readBignum(in, pos, tag.toInt, end, CanonicalValue.MaxIntegerBits, tooWide, numbers).flatMap {
          case (n, e) => CanonicalValue.int(n).map(Scalar(_, e))
        }
      case TagRational if tag.isValidInt => readRational(in, pos, end, numbers)
      case _                             => Unsupported(pos, UnsupportedItem.Tag(tag)).asLeft
    }

  /**
   * A bignum's integer, in order: a byte string (`NonCanonical`), present in full (`UnexpectedEnd`), in canonical form
   * (`NonCanonical`), and at most `limit` wide (`tooWide`), all before the integer is built. Java's `bitLength` of `m`
   * and of `-1 - m` are both `m`'s, so either tag's width is its magnitude's: 8 bits per byte after the first, and the
   * first byte's own.
   */
  private def readBignum(
    in:      ByteVector,
    pos:     Long,
    tag:     Int,
    end:     Long,
    limit:   Int,
    tooWide: CanonicalError,
    numbers: Numbers
  ): Either[CanonicalError, (BigInt, Long)] =
    readHead(in, end).flatMap {
      case Head(2, len, bodyStart) =>
        readSpan(in, bodyStart, len).flatMap {
          case (b, e) =>
            if (b.headOption.forall(_ == 0)) NonCanonical(pos, NonCanonicalReason.BignumLeadingZero).asLeft
            else if (b.size <= 8) NonCanonical(pos, NonCanonicalReason.BignumInRange).asLeft
            else if (8L * (b.size - 1) + (32 - Integer.numberOfLeadingZeros(b(0) & 0xff)) > limit) tooWide.asLeft
            else {
              val magnitude = numbers.magnitude(b)
              (if (tag == TagPositiveBignum) magnitude else -1 - magnitude, e).asRight
            }
        }
      case _ => NonCanonical(pos, NonCanonicalReason.BignumNotBytes).asLeft
    }

  /**
   * A rational's numerator or denominator, refused when wider than [[CanonicalValue.MaxRationalBits]]: a bignum's width
   * is checked from its length, before it is built and before any gcd, so a wide part costs no more than reading it. Its
   * encoded width ([[InputCharge.Rational]]) is the head argument's for a part in its head, the payload's for a bignum.
   */
  private def readPart(in: ByteVector, pos: Long, numbers: Numbers): Either[CanonicalError, Part] =
    readHead(in, pos).flatMap {
      case Head(0, n, end) => Part(n, end - pos - 1, end).asRight
      case Head(1, n, end) => Part(-1 - n, end - pos - 1, end).asRight
      case Head(6, t, end) if t == TagPositiveBignum || t == TagNegativeBignum =>
        val tooWide = RationalTooWide(CanonicalValue.MaxRationalBits)
        readBignum(in, pos, t.toInt, end, CanonicalValue.MaxRationalBits, tooWide, numbers).map {
          case (n, e) => Part(n, Metered.partWidth(n), e)
        }
      case _ => NonCanonical(pos, NonCanonicalReason.RationalNotInteger).asLeft
    }

  /**
   * In order: the pair, the numerator and its width, the denominator and its width, the denominator's range
   * (docs/specs/conformance.md §5). Lowest terms, the one gcd, is checked by the caller, after the rational's charge.
   */
  private def readRational(in: ByteVector, pos: Long, end: Long, numbers: Numbers): Either[CanonicalError, Item] =
    for {
      pair <- readHead(in, end)
      _    <- Either.cond(pair.major == 4 && pair.argument == BigInt(2), (), NonCanonical(pos, NonCanonicalReason.RationalNotPair))
      num  <- readPart(in, pair.end, numbers)
      den  <- readPart(in, num.end, numbers)
      _    <- Either.cond(den.value >= 2, (), NonCanonical(pos, NonCanonicalReason.RationalDenominator))
    } yield Fraction(num, den, pos, den.end)

  private def readText(in: ByteVector, pos: Long, len: BigInt): Either[CanonicalError, (CText, Long)] =
    readSpan(in, pos, len).flatMap {
      case (b, end) =>
        val raw = b.toArray
        if (!Utf8.isWellFormed(raw)) InvalidUtf8(pos).asLeft
        else CanonicalValue.text(new String(raw, UTF_8)).map(t => (t, end))
    }

  private def readSpan(in: ByteVector, pos: Long, len: BigInt): Either[CanonicalError, (ByteVector, Long)] =
    Either.cond(len <= BigInt(in.size - pos), (in.slice(pos, pos + len.toLong), pos + len.toLong), UnexpectedEnd(pos))

  /** Every element needs at least one byte, so a count beyond the remaining input is truncated, not allocated. */
  private def count(in: ByteVector, pos: Long, n: BigInt, perEntry: Int): Either[CanonicalError, Long] =
    Either.cond(n * perEntry <= BigInt(in.size - pos), n.toLong, UnexpectedEnd(pos))

  private def byteAt(in: ByteVector, pos: Long): Either[CanonicalError, Int] =
    Either.cond(pos >= 0 && pos < in.size, in(pos) & 0xff, UnexpectedEnd(pos))
}

/** RFC 3629 well-formed UTF-8: shortest form, no surrogates, at most U+10FFFF. */
object Utf8 {

  def isWellFormed(a: Array[Byte]): Boolean = check(a, 0)

  private def at(a:     Array[Byte], i: Int): Int = if (i < a.length) a(i) & 0xff else -1
  private def cont(a:   Array[Byte], i: Int): Boolean = (at(a, i) & 0xc0) == 0x80 && at(a, i) >= 0
  private def within(a: Array[Byte], i: Int, lo: Int, hi: Int): Boolean = at(a, i) >= lo && at(a, i) <= hi

  @tailrec
  private def check(a: Array[Byte], i: Int): Boolean =
    if (i >= a.length) true
    else {
      val b = at(a, i)
      val width =
        if (b < 0x80) 1
        else if (b >= 0xc2 && b <= 0xdf && cont(a, i + 1)) 2
        else if (b == 0xe0 && within(a, i + 1, 0xa0, 0xbf) && cont(a, i + 2)) 3
        else if (((b >= 0xe1 && b <= 0xec) || b == 0xee || b == 0xef) && cont(a, i + 1) && cont(a, i + 2)) 3
        else if (b == 0xed && within(a, i + 1, 0x80, 0x9f) && cont(a, i + 2)) 3
        else if (b == 0xf0 && within(a, i + 1, 0x90, 0xbf) && cont(a, i + 2) && cont(a, i + 3)) 4
        else if (b >= 0xf1 && b <= 0xf3 && cont(a, i + 1) && cont(a, i + 2) && cont(a, i + 3)) 4
        else if (b == 0xf4 && within(a, i + 1, 0x80, 0x8f) && cont(a, i + 2) && cont(a, i + 3)) 4
        else 0
      width > 0 && check(a, i + width)
    }
}
