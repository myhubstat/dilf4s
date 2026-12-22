package xyz.kd5ujc.core.canonical

import java.nio.charset.StandardCharsets

import cats.Show
import cats.syntax.either._

import scala.annotation.tailrec
import scala.collection.immutable.TreeMap

import xyz.kd5ujc.numerics.Ratio

import scodec.bits.ByteVector

/**
 * The canonical data model (docs/specs/canonical-encoding.md §1). Invariants are enforced by the smart constructors in
 * the companion: integers are within [[CanonicalValue.MaxIntegerBits]], rationals are never integers and their parts
 * are within [[CanonicalValue.MaxRationalBits]], text
 * holds no unpaired surrogates, maps hold unique keys and no null values, and nesting never exceeds
 * [[CanonicalValue.MaxDepth]] — so every constructible value is decodable.
 */
sealed trait CanonicalValue extends Product with Serializable {

  /** Nesting depth: 0 for scalars, 1 + the deepest child for arrays and maps. */
  def depth: Int

  /**
   * A portable measure of size, cached at construction: one per node, plus the UTF-8 length of text and map keys, the
   * length of byte strings, and the 64-bit limbs of numbers (numerator and denominator). Shared sub-values count every
   * time they occur, so the weight bounds the work of any full traversal; it saturates at `Long.MaxValue`.
   */
  def weight: Long

  /**
   * How many nodes the value has, cached at construction beside [[weight]] and in the same pass: one per null, boolean,
   * integer, text and byte string, two per rational, one per array, and one per map and one more per key. It is the
   * weight without its payload (the UTF-8 bytes of text and keys, the bytes of byte strings, and each number part's
   * 64-bit limbs past its first), so `weight - nodes` is that payload while neither saturates. Shared sub-values count
   * every time they occur; it saturates at `Long.MaxValue`, as the weight does, and is never more than the weight.
   */
  def nodes: Long

  /** A readable form, bounded however often the value repeats a shared part ([[CanonicalValue.inspect]]). */
  final override def toString: String = CanonicalValue.inspect(this)
}

object CanonicalValue {

  val MaxDepth: Int = xyz.kd5ujc.models.limits.CanonicalMaxDepth

  /**
   * The widest numerator or denominator a rational has, in `bitLength` bits (docs/specs/canonical-encoding.md §1): the
   * integer bound, [[MaxIntegerBits]], and far past every JLVM number (4096 bits).
   * Checking lowest terms takes a gcd, superlinear in its operands, so a decoder refuses a wider part before any gcd: a
   * rational's decoding then costs at most one gcd of two numbers this wide, about 4 KiB each, and stays linear in its
   * input. [[number]] refuses a wider rational too, so no value is built that no decoder accepts.
   */
  val MaxRationalBits: Int = xyz.kd5ujc.models.limits.CanonicalMaxRationalBits

  /**
   * The widest integer, in `bitLength` bits (docs/specs/canonical-encoding.md §1): the widest whose every integer has
   * at most 10,000 digits (`2^33219 < 10^10000`), so every integer renders as JSON; `8e9999` is an integer and `9e9999`
   * is not. Far past every JLVM number (4096 bits), and the width of a rational's parts too. [[int]] refuses a
   * wider one, and a decoder refuses a wider bignum from its length, before it builds the integer: no value is built
   * that no decoder accepts, and none is so wide that what reads it (rendering, arithmetic, hashing) is unbounded.
   */
  val MaxIntegerBits: Int = xyz.kd5ujc.models.limits.CanonicalMaxIntegerBits

  implicit val canonicalValueShow: Show[CanonicalValue] = Show.fromToString

  /** How much of a value [[inspect]] shows, in units of weight; the rest is `…` (the SDKs' `DEBUG_BUDGET`). */
  val DebugBudget: Long = 1L << 16

  /** How many arrays and maps deep [[inspect]] shows; deeper ones are `…` (the SDKs' `DEBUG_DEPTH`). */
  val DebugDepth: Int = 16

  /** Numbers up to this many bits are shown in decimal, wider ones by their bit length: decimal conversion is superlinear. */
  private val ShownBits = 256

  /**
   * A readable form of `value` (CBOR diagnostic style, as the TypeScript SDK's `inspect`: `[1, "a", h'00ff', 1/3,
   * {"k": null}]`, a map's keys in its own order), bounded however often it repeats a shared part: scalars spend their
   * weight and containers and map keys theirs from a budget of [[DebugBudget]], nothing deeper than [[DebugDepth]] is
   * shown, and what is not shown is `…`. One stack-safe pass; a map's entries are read lazily, as they are shown.
   */
  def inspect(value: CanonicalValue): String = {
    @tailrec
    def go(todo: List[Inspecting], units: Long, out: Vector[String]): String =
      todo match {
        case Nil => out.mkString
        case Inspecting.Show(v, open) :: rest =>
          v match {
            case CArray(vs) if units >= 1 && open < DebugDepth => go(Inspecting.Items(vs, 0, open + 1) :: rest, units - 1, out :+ "[")
            case m: CMap if units >= 1 && open < DebugDepth =>
              go(Inspecting.Members(m.entries.iterator.to(LazyList), first = true, open + 1) :: rest, units - 1, out :+ "{")
            // an elided container still costs a unit, so the output stays within the budget
            case CArray(_) | CMap(_)    => go(rest, (units - 1).max(0L), out :+ Elided)
            case s if s.weight <= units => go(rest, units - s.weight, out :+ scalarText(s))
            case _                      => go(rest, 0L, out :+ Elided)
          }
        case Inspecting.Items(vs, i, open) :: rest =>
          if (i >= vs.size) go(rest, units, out :+ "]")
          else {
            val sep = if (i > 0) Vector(", ") else Vector.empty
            if (units == 0L) go(rest, units, out ++ sep :+ Elided :+ "]")
            else go(Inspecting.Show(vs(i), open) :: Inspecting.Items(vs, i + 1, open) :: rest, units, out ++ sep)
          }
        case Inspecting.Members(entries, first, open) :: rest =>
          entries match {
            case (k, v) #:: more =>
              val sep = if (first) Vector.empty else Vector(", ")
              // a key has at least as many UTF-8 bytes as UTF-16 units: one too long is refused before it is measured
              val key = if (units == 0L || k.length >= units) units + 1 else 1L + Utf16.utf8Length(k)
              if (key > units) go(rest, 0L, out ++ sep :+ Elided :+ "}")
              else
                go(
                  Inspecting.Show(v, open) :: Inspecting.Members(more, first = false, open) :: rest,
                  units - key,
                  out ++ sep :+ quotedText(k) :+ ": "
                )
            case _ => go(rest, units, out :+ "}")
          }
      }
    go(List(Inspecting.Show(value, 0)), DebugBudget, Vector.empty)
  }

  private val Elided = "…"

  /** What [[inspect]] has still to show, innermost first: a value under `open` containers, or the rest of one. */
  sealed private trait Inspecting

  private object Inspecting {
    final case class Show(value: CanonicalValue, open: Int) extends Inspecting
    final case class Items(values: Vector[CanonicalValue], next: Int, open: Int) extends Inspecting
    final case class Members(rest: LazyList[(String, CanonicalValue)], first: Boolean, open: Int) extends Inspecting
  }

  private def quotedText(s: String): String = CanonicalJson.render(new CText(s)(1L + Utf16.utf8Length(s)) {}).getOrElse(Elided)

  private def scalarText(v: CanonicalValue): String =
    v match {
      case CNull    => "null"
      case CBool(b) => b.toString
      case CInt(n)  => if (n.bitLength <= ShownBits) n.toString else s"<int of ${n.bitLength} bits>"
      case CRational(r) =>
        if (r.numerator.bitLength <= ShownBits && r.denominator.bitLength <= ShownBits) s"${r.numerator}/${r.denominator}"
        else s"<rational of ${r.numerator.bitLength}/${r.denominator.bitLength} bits>"
      case CText(s)  => quotedText(s)
      case CBytes(b) => s"h'${b.toHex}'"
      case _         => Elided
    }

  sealed trait Scalar extends CanonicalValue {
    final val depth: Int = 0
  }

  case object CNull extends Scalar {
    final val weight: Long = 1L
    final def nodes: Long = 1L
  }

  final case class CBool(value: Boolean) extends Scalar {
    final val weight: Long = 1L
    final def nodes: Long = 1L
  }

  /** An integer within [[MaxIntegerBits]]: built by [[int]], which checks the width, or from a `Long`, which fits. */
  sealed abstract case class CInt(value: BigInt) extends Scalar {
    final val weight: Long = 1L + value.bitLength / 64
    final def nodes: Long = 1L
  }

  object CInt {

    /** Any 64-bit integer, which is always within [[MaxIntegerBits]]. */
    def apply(value: Long): CInt = new CInt(BigInt(value)) {}
  }

  sealed abstract case class CRational(value: Ratio) extends Scalar {
    final val weight: Long = 2L + value.numerator.bitLength / 64 + value.denominator.bitLength / 64
    final def nodes: Long = 2L
  }

  /**
   * Text, with its weight (1 and its UTF-8 length) outside the case class's own parameters, as [[CArray]]'s sizes are:
   * [[text]] measures the text it has checked, and the constructors that build text from text already checked
   * ([[joinedText]], [[slicedText]], [[hexText]]) know it without reading the text again.
   */
  sealed abstract case class CText(value: String)(final val weight: Long) extends Scalar {
    final def nodes: Long = 1L
  }

  /** A byte string, flat by construction ([[FlatBytes]]): no rope or buffer reaches a canonical value. */
  sealed abstract case class CBytes(value: FlatBytes) extends Scalar {
    // saturating: a host's lazy view (`ByteVector.low`) can be as long as `Long.MaxValue`
    final val weight: Long = Weight.add(1L, value.size)
    final def nodes: Long = 1L
  }

  object CBytes {

    /** `value`, flattened: O(1) when it is one chunk (as decoded, encoded and JLVM-made bytes are), one copy otherwise. */
    def apply(value: ByteVector): CBytes = new CBytes(FlatBytes(value)) {}
  }

  /**
   * An array, with its depth, weight and node count, which [[arrayOf]] measures in one pass over its values. They are
   * outside the case class's own parameters, so equality, hashing and matching see the values alone.
   */
  sealed abstract case class CArray(values: Vector[CanonicalValue])(final val depth: Int, final val weight: Long, final val nodes: Long)
      extends CanonicalValue

  /** An array of `values`, its depth, weight and node count measured in one pass over them. */
  private def arrayOf(values: Vector[CanonicalValue]): CArray = {
    @tailrec
    def go(rest: Iterator[CanonicalValue], deepest: Int, weight: Long, nodes: Long): CArray =
      if (!rest.hasNext) new CArray(values)(1 + deepest, weight, nodes) {}
      else {
        val v = rest.next()
        go(rest, math.max(deepest, v.depth), Weight.add(weight, v.weight), Weight.add(nodes, v.nodes))
      }
    go(values.iterator, 0, 1L, 1L)
  }

  /**
   * Besides its entries, a map keeps how many of its values have each depth, its weight and its node count: [[updated]]
   * and [[removed]] then change one entry in O(log n) instead of a pass over all of them. Its entries are
   * [[CanonicalEntries]], in [[KeyOrder.Default]] (UTF-16 order) and no other: keys are compared, never hashed, so keys
   * chosen to collide cannot slow a map down. They iterate in that order, not the encoding's. Equality is on the entries
   * alone.
   */
  sealed abstract case class CMap(entries: CanonicalEntries[CanonicalValue]) extends CanonicalValue {
    private[canonical] def childDepths: TreeMap[Int, Int]

    /** The order `entries` is in, which also measures keys. */
    private[canonical] def keys: KeyOrder
  }

  final private class MapNode(
    entries:         CanonicalEntries[CanonicalValue],
    val keys:        KeyOrder,
    val childDepths: TreeMap[Int, Int],
    val weight:      Long,
    val nodes:       Long
  ) extends CMap(entries) {
    val depth: Int = if (childDepths.isEmpty) 1 else 1 + childDepths.lastKey
  }

  private def counted(h: TreeMap[Int, Int], depth: Int, by: Int): TreeMap[Int, Int] = {
    val n = h.getOrElse(depth, 0) + by
    if (n <= 0) h - depth else h.updated(depth, n)
  }

  /** A map's weight, node count, and how many of its values have each depth. */
  final private case class Sizes(weight: Long, nodes: Long, depths: TreeMap[Int, Int])

  /**
   * The weight, node count and depth counts of a map of `entries`, in one pass: a key `k` weighs `key(k)` (1 and its
   * UTF-8 length) and is one node, and each value adds its own.
   */
  private def sized[K](entries: Iterator[(K, CanonicalValue)], key: K => Long): Sizes = {
    @tailrec
    def go(weight: Long, nodes: Long, depths: TreeMap[Int, Int]): Sizes =
      if (!entries.hasNext) Sizes(weight, nodes, depths)
      else {
        val (k, v) = entries.next()
        go(Weight.add(weight, Weight.add(key(k), v.weight)), Weight.add(nodes, Weight.add(1L, v.nodes)), counted(depths, v.depth, 1))
      }
    go(1L, 1L, TreeMap.empty)
  }

  /** The sizes of `entries`, measuring each key once: for keys known to be well-formed. */
  private def recounted(entries: CanonicalEntries[CanonicalValue], keys: KeyOrder): Sizes =
    sized[String](entries.iterator, k => 1L + keys.measure(k))

  /** A map from entries in `keys`'s order with well-formed keys: one pass for its sizes and depth counts. */
  private def mapOf(entries: CanonicalEntries[CanonicalValue], keys: KeyOrder): CMap = {
    val sizes = recounted(entries, keys)
    new MapNode(entries, keys, sizes.depths, sizes.weight, sizes.nodes)
  }

  /**
   * A map of unique text keys and non-null values: each key's weight is the one its [[CText]] cached, so no key is
   * rescanned; the keys are only compared, O(n log n) times.
   */
  private def ofText(entries: Vector[(CText, CanonicalValue)], keys: KeyOrder): CMap =
    textMap(CanonicalEntries.inserted(entries.iterator.map { case (k, v) => k.value -> v }, keys), entries.iterator, keys)

  /**
   * A map of `entries`, in `keys`'s order, whose keys and values `texts` gives again in any order: each key's weight is
   * the one its [[CText]] cached, so no key is rescanned.
   */
  private def textMap(entries: CanonicalEntries[CanonicalValue], texts: Iterator[(CText, CanonicalValue)], keys: KeyOrder): CMap = {
    val sizes = sized[CText](texts, _.weight)
    new MapNode(entries, keys, sizes.depths, sizes.weight, sizes.nodes)
  }

  /**
   * The keys of a map, checked once: text, distinct, and put in the map's order once. A map with exactly these keys is
   * then built from their values ([[shapedMap]]) without comparing or measuring a key: a program's map expression, which
   * is built again at every evaluation. `keys` are in the order their values are given; `slots` holds each one's
   * position among them, in `order`. Not a case class, so [[mapShape]] is the only way in; equality is on the keys.
   */
  final class MapShape private[CanonicalValue] (
    val keys:                          Vector[CText],
    private[CanonicalValue] val slots: CanonicalEntries[Int],
    private[CanonicalValue] val order: KeyOrder
  ) {
    override def equals(that: Any): Boolean = that match {
      case s: MapShape => s.keys == keys
      case _           => false
    }
    override def hashCode: Int = keys.hashCode
    override def toString: String = s"MapShape(${keys.map(_.value).map(Preview.of).mkString(", ")})"
  }

  /**
   * `m` with entry `key` changed from `before` to `after`; a saturated weight is recounted, with the node count. The
   * key's weight is the one its [[CText]] cached, so a change never rescans the key. A node count is never more than
   * the weight, so below a saturated weight neither is saturated, and both change by the entry exactly.
   */
  private def changed(m: CMap, key: CText, before: Option[CanonicalValue], after: Option[CanonicalValue]): CMap = {
    val entries = after.fold(m.entries.removed(key.value))(m.entries.updated(key.value, _))
    def without = before.fold(m.childDepths)(v => counted(m.childDepths, v.depth, -1))
    def entry(v:      CanonicalValue): Long = Weight.add(key.weight, v.weight)
    def entryNodes(v: CanonicalValue): Long = Weight.add(1L, v.nodes)
    val sizes =
      if (m.weight == Weight.Max) recounted(entries, m.keys)
      else
        Sizes(
          Weight.add(m.weight - before.fold(0L)(entry), after.fold(0L)(entry)),
          Weight.add(m.nodes - before.fold(0L)(entryNodes), after.fold(0L)(entryNodes)),
          after.fold(without)(v => counted(without, v.depth, 1))
        )
    new MapNode(entries, m.keys, sizes.depths, sizes.weight, sizes.nodes)
  }

  val True: CanonicalValue = CBool(true)
  val False: CanonicalValue = CBool(false)
  val EmptyArray: CArray = arrayOf(Vector.empty)
  val EmptyMap: CMap = mapOf(CanonicalEntries.empty, KeyOrder.Default)
  val EmptyText: CText = new CText("")(1L) {}

  /** The integer `value`, refused when it is wider than [[MaxIntegerBits]] (the only constructor of a wider [[CInt]]). */
  def int(value: BigInt): Either[CanonicalError.IntegerTooWide, CInt] =
    Either.cond(value.bitLength <= MaxIntegerBits, new CInt(value) {}, CanonicalError.IntegerTooWide(MaxIntegerBits))

  /**
   * A number in the single numeric domain: integral values are always [[CInt]], refused when wider than
   * [[MaxIntegerBits]], and a rational is refused when its numerator or denominator is wider than [[MaxRationalBits]]
   * (its only constructor).
   */
  def number(value: Ratio): Either[CanonicalError.RationalTooWide | CanonicalError.IntegerTooWide, CanonicalValue] =
    value.toBigIntExact.fold[Either[CanonicalError.RationalTooWide | CanonicalError.IntegerTooWide, CanonicalValue]](
      Either.cond(
        value.numerator.bitLength <= MaxRationalBits && value.denominator.bitLength <= MaxRationalBits,
        new CRational(value) {},
        CanonicalError.RationalTooWide(MaxRationalBits)
      )
    )(int)

  /** Text, refused when it holds an unpaired surrogate; measured once checked. */
  def text(value: String): Either[CanonicalError, CText] =
    Either.cond(Utf16.isWellFormed(value), new CText(value)(1L + Utf16.utf8Length(value)) {}, CanonicalError.UnpairedSurrogate)

  /**
   * `parts` end to end, with `separator` between each two. Text made of well-formed text is well-formed, and its UTF-8
   * length is the sum of theirs, so the result is neither checked nor measured again: each part is copied once, and
   * the weight is summed from theirs (saturating, as every weight does).
   */
  private[kd5ujc] def joinedText(parts: Vector[CText], separator: CText): CText = {
    val values = new Array[String](parts.size)
    @tailrec
    def gather(rest: Iterator[CText], i: Int, bytes: Long): Long =
      if (!rest.hasNext) bytes
      else {
        val part = rest.next()
        values(i) = part.value
        gather(rest, i + 1, Weight.add(bytes, part.weight - 1L))
      }
    val bytes = gather(parts.iterator, 0, 0L)
    val separators = Weight.times(separator.weight - 1L, (parts.size - 1).max(0).toLong)
    new CText(String.join(separator.value, values*))(Weight.add(1L, Weight.add(bytes, separators))) {}
  }

  /**
   * `t`'s UTF-16 units from `from` until `until` (`0 <= from <= until <= t.value.length`, as `substring` takes them):
   * what [[text]] gives for that substring. A non-empty cut between the two units of a surrogate pair would leave an
   * unpaired one, `UnpairedSurrogate`; no other cut can, since `t` is well-formed. The weight is measured over the
   * shorter of what is kept and what is dropped, so taking a short text out of long padding reads none of the padding
   * again.
   */
  private[kd5ujc] def slicedText(t: CText, from: Int, until: Int): Either[CanonicalError, CText] = {
    val s = t.value
    def splits(i: Int): Boolean =
      i > 0 && i < s.length && Character.isHighSurrogate(s.charAt(i - 1)) && Character.isLowSurrogate(s.charAt(i))
    if (from == until) EmptyText.asRight
    else if (splits(from) || splits(until)) CanonicalError.UnpairedSurrogate.asLeft
    else if (from == 0 && until == s.length) t.asRight
    else {
      val kept = until - from
      val weight =
        if (kept <= s.length - kept) 1L + Utf16.utf8Length(s, from, until)
        else t.weight - Utf16.utf8Length(s, 0, from) - Utf16.utf8Length(s, until, s.length)
      (new CText(s.substring(from, until))(weight) {}).asRight
    }
  }

  def bytes(value: ByteVector): CanonicalValue = CBytes(value)

  def array(values: Vector[CanonicalValue]): Either[CanonicalError, CArray] =
    withinDepth(arrayOf(values))

  /**
   * Builds a map, dropping null-valued entries; invalid or duplicate keys are rejected, the first in input order. Each
   * key is measured once and compared O(log n) times.
   */
  def map(entries: Iterable[(String, CanonicalValue)]): Either[CanonicalError, CMap] = map(entries, KeyOrder.Default)

  /** [[map]] in `keys`'s order: production passes [[KeyOrder.Default]]. */
  private[canonical] def map(entries: Iterable[(String, CanonicalValue)], keys: KeyOrder): Either[CanonicalError, CMap] =
    collect(entries.toList, keys, CanonicalEntries.emptyIn(keys), TreeMap.empty, 1L, 1L).flatMap(withinDepth)

  /**
   * The shape of `keys`, given in the order their values will be: each key inserted once, O(n log n) comparisons, and
   * none measured. A repeated key, which would otherwise be counted twice in the weight, is refused, the first repeat
   * in that order.
   */
  private[kd5ujc] def mapShape(keys: Vector[CText]): Either[CanonicalError, MapShape] = mapShape(keys, KeyOrder.Default)

  /** [[mapShape]] in `order`: production passes [[KeyOrder.Default]]. */
  private[canonical] def mapShape(keys: Vector[CText], order: KeyOrder): Either[CanonicalError, MapShape] =
    CanonicalEntries.from(keys.map(_.value).zipWithIndex, order).map(new MapShape(keys, _, order))

  /**
   * The map of `shape`'s keys to `values`, given in the order of [[MapShape.keys]]: null values are dropped and depth is
   * checked; as many values as keys are expected (`ArrayLength`). Its tree is the shape's, the slots of null values
   * dropped and each other slot replaced by its value, so no key is compared or measured: O(n), each key's weight the
   * one its [[CText]] cached.
   */
  private[kd5ujc] def shapedMap(shape: MapShape, values: Vector[CanonicalValue]): Either[CanonicalError, CMap] = {
    val n = shape.keys.size
    if (values.size != n) CanonicalError.TypeMismatch(SchemaReason.ArrayLength(values.size.toLong, n, Some(n))).asLeft
    else {
      val sizes = shapedSizes(shape.keys, values)
      // with no null value every slot is kept: the shape's tree is copied once, its values replaced, and never filtered
      val kept = if (sizes.nulls == 0) shape.slots else shape.slots.filter { case (_, i) => values(i) != CNull }
      withinDepth(new MapNode(kept.mapped(values(_)), shape.order, sizes.depths, sizes.weight, sizes.nodes))
    }
  }

  /** [[Sizes]] of a shaped map, and how many of its values were null and so dropped. */
  final private case class ShapedSizes(weight: Long, nodes: Long, depths: TreeMap[Int, Int], nulls: Int)

  /**
   * The sizes of the map of `keys` to `values` (as many of each) without its null values, as [[sized]] measures them,
   * each key's weight the one its [[CText]] cached: one pass for the weight, node count and the range of depths. The
   * depth counts are one entry when every value has the same depth, as the values of a small map expression usually
   * do, and are counted value by value otherwise.
   */
  private def shapedSizes(keys: Vector[CText], values: Vector[CanonicalValue]): ShapedSizes = {
    val n = values.size
    @tailrec
    def go(i: Int, weight: Long, nodes: Long, nulls: Int, low: Int, high: Int): ShapedSizes =
      if (i >= n) {
        val kept = n - nulls
        val depths =
          if (kept == 0) TreeMap.empty[Int, Int]
          else if (low == high) TreeMap.empty[Int, Int].updated(low, kept)
          else counts(0, TreeMap.empty)
        ShapedSizes(weight, nodes, depths, nulls)
      } else {
        val v = values(i)
        if (v == CNull) go(i + 1, weight, nodes, nulls + 1, low, high)
        else
          go(
            i + 1,
            Weight.add(weight, Weight.add(keys(i).weight, v.weight)),
            Weight.add(nodes, Weight.add(1L, v.nodes)),
            nulls,
            math.min(low, v.depth),
            math.max(high, v.depth)
          )
      }
    @tailrec
    def counts(i: Int, depths: TreeMap[Int, Int]): TreeMap[Int, Int] =
      if (i >= n) depths
      else {
        val v = values(i)
        counts(i + 1, if (v == CNull) depths else counted(depths, v.depth, 1))
      }
    go(0, 1L, 1L, 0, Int.MaxValue, Int.MinValue)
  }

  /**
   * A map whose keys are text values already, each once: [[mapShape]], then [[shapedMap]], in one call. Each key's
   * weight is the one its [[CText]] cached, so no key is rescanned. Null values are dropped; depth is checked.
   */
  private[canonical] def textKeyed(entries: Vector[(CText, CanonicalValue)]): Either[CanonicalError, CMap] =
    textKeyed(entries, KeyOrder.Default)

  /** [[textKeyed]] in `keys`'s order: production passes [[KeyOrder.Default]]. */
  private[canonical] def textKeyed(entries: Vector[(CText, CanonicalValue)], keys: KeyOrder): Either[CanonicalError, CMap] =
    mapShape(entries.map(_._1), keys).flatMap(shapedMap(_, entries.map(_._2)))

  /**
   * `m` with `key` set to `value`, or removed when `value` is null, in O(log n). The key is already well-formed text, so
   * only depth is checked: no existing key is revalidated.
   */
  def updated(m: CMap, key: CText, value: CanonicalValue): Either[CanonicalError, CMap] =
    if (value == CNull) removed(m, key).asRight else withinDepth(changed(m, key, m.entries.get(key.value), Option(value)))

  /** `m` without `key`, in O(log n). */
  def removed(m: CMap, key: CText): CMap = m.entries.get(key.value).fold(m)(v => changed(m, key, Option(v), scala.None))

  /** Maps merged left to right, later keys winning; every key is already valid, and depth cannot grow. */
  def merged(maps: Vector[CMap]): CMap = merged(maps, KeyOrder.Default)

  /** [[merged]] in `keys`'s order: production passes [[KeyOrder.Default]]. Each key of the result is measured once. */
  private[canonical] def merged(maps: Vector[CMap], keys: KeyOrder): CMap =
    mapOf(maps.foldLeft(CanonicalEntries.emptyIn[CanonicalValue](keys))((acc, m) => acc.concat(m.entries)), keys)

  /**
   * For dilf4s's own fixed-shape records (e.g. trie node commitments): unique ASCII keys known at compile time and
   * shallow values. Null values are still dropped. Never use with external input.
   */
  private[kd5ujc] def trustedMap(entries: List[(String, CanonicalValue)]): CMap =
    mapOf(CanonicalEntries.inserted(entries.filter { case (_, v) => v != CNull }, KeyOrder.Default), KeyOrder.Default)

  /** For the strict decoder, which bounds depth and has verified unique, ordered text keys and non-null values. */
  private[canonical] def decodedArray(values: Vector[CanonicalValue]): CArray = arrayOf(values)
  private[canonical] def decodedMap(entries:  Vector[(CText, CanonicalValue)], keys: KeyOrder): CMap = ofText(entries, keys)

  /**
   * `v` with every scalar `s` in it (map keys aside) replaced by `f(s)`, each container rebuilt once, through an explicit
   * stack: stack-safe at any depth. Total: a scalar in place of a scalar changes no depth and no key, so every rebuilt
   * container is valid; a map's value that `f` makes null drops its entry, as in every map. O(weight) time and memory:
   * a part shared in `v` is rebuilt each time it occurs, so bound the weight first.
   */
  private[kd5ujc] def mapScalars(v: CanonicalValue)(f: Scalar => Scalar): CanonicalValue =
    rebuilt(Rebuild.Open(v), Nil, f)

  /**
   * "0x" and the lowercase hex of `b` (the JLVM's JSON surface form of bytes): ASCII, so well-formed, and as many UTF-8
   * bytes as it has characters. Written once, as Latin-1 bytes, into the text's own array.
   */
  private[kd5ujc] def hexText(b: ByteVector): CText = {
    val bytes = b.toArrayUnsafe
    // the text's array, local to this call until the text is made from it
    val out = new Array[Byte](2 + 2 * bytes.length)
    out(0) = '0'
    out(1) = 'x'
    @tailrec
    def write(i: Int): Array[Byte] =
      if (i >= bytes.length) out
      else {
        out(2 + 2 * i) = hexDigit((bytes(i) >> 4) & 0x0f)
        out(3 + 2 * i) = hexDigit(bytes(i) & 0x0f)
        write(i + 1)
      }
    new CText(new String(write(0), StandardCharsets.ISO_8859_1))(1L + out.length) {}
  }

  /** The lowercase hex digit of `d` (0 to 15), without a branch: `a` to `f` are 39 past `9` + 1. */
  private def hexDigit(d: Int): Byte = ('0' + d + (((9 - d) >> 31) & 39)).toByte

  /** [[mapScalars]]'s next step: a value to open, a value rebuilt, or an open container to advance. */
  sealed private trait Rebuild

  /** A container [[mapScalars]] has open: its parts, the next to rebuild, and those rebuilt. */
  sealed private trait Opened

  private object Rebuild {
    final case class Open(value: CanonicalValue) extends Rebuild
    final case class Done(value: CanonicalValue) extends Rebuild
    final case class Advance(container: Opened) extends Rebuild
    final case class Items(items: Vector[CanonicalValue], next: Int, built: Vector[CanonicalValue]) extends Opened
    final case class Entries(m: CMap, entries: Vector[(String, CanonicalValue)], next: Int, built: Vector[(String, CanonicalValue)])
        extends Opened
  }

  /** One step of [[mapScalars]], with the containers open around it, innermost first. */
  @tailrec
  private def rebuilt(step: Rebuild, open: List[Opened], f: Scalar => Scalar): CanonicalValue = {
    import Rebuild._
    (step, open) match {
      case (Open(CArray(vs)), _) => rebuilt(Advance(Items(vs, 0, Vector.empty)), open, f)
      case (Open(m: CMap), _)    => rebuilt(Advance(Entries(m, m.entries.toVector, 0, Vector.empty)), open, f)
      case (Open(s: Scalar), _)  => rebuilt(Done(f(s)), open, f)
      case (Advance(Items(items, next, built)), _) =>
        if (next < items.size) rebuilt(Open(items(next)), Items(items, next + 1, built) :: open, f)
        else rebuilt(Done(arrayOf(built)), open, f)
      case (Advance(Entries(m, entries, next, built)), _) =>
        if (next < entries.size) rebuilt(Open(entries(next)._2), Entries(m, entries, next + 1, built) :: open, f)
        else rebuilt(Done(mapOf(CanonicalEntries.inserted(built.iterator.filter(_._2 != CNull), m.keys), m.keys)), open, f)
      case (Done(x), Nil)                               => x
      case (Done(x), Items(items, next, built) :: rest) => rebuilt(Advance(Items(items, next, built :+ x)), rest, f)
      case (Done(x), Entries(m, entries, next, built) :: rest) =>
        rebuilt(Advance(Entries(m, entries, next, built :+ (entries(next - 1)._1 -> x))), rest, f)
    }
  }

  /**
   * Whether `a` and `b` are the same value: the case classes' structural equality (`a == b`). Each pair is checked
   * cheapest first: one object, then for containers the weights, depths and sizes both values cached when they were
   * built (equal values have equal ones), then their elements in order, a map's entries in its keys' order (every
   * [[KeyOrder]] compares keys as [[KeyOrder.Default]] does). The first difference ends the walk, so it reads at most
   * the smaller value's weight. Every test is on a concrete class and every size a field of one, and nothing calls
   * `equals` on a value or the trait's members: no call here dispatches on a value's kind at a call site that equality
   * elsewhere in the process shares. Its leaves' own `equals` (of `BigInt`, `String` and bytes) and the collections'
   * iterators are library code, which other callers run too.
   *
   * A container's elements are compared in a tail-recursive loop, and only a pair of containers descends, so the walk
   * holds at most three frames a level of nesting ([[same]], [[sameItems]] and its loop for an array; [[same]] and its
   * loop for a map), and a value has at most [[MaxDepth]] levels. The derived equality goes through more, the collection
   * library's `equals` and `sameElements` among them, at every level. An explicit stack would allocate a frame for
   * every pair of containers, which costs about twice the walk itself.
   */
  def same(a: CanonicalValue, b: CanonicalValue): Boolean =
    (a eq b) || (a match {
      case x: CArray =>
        b match {
          case y: CArray => x.weight == y.weight && x.depth == y.depth && x.values.size == y.values.size && sameItems(x.values, y.values)
          case _         => false
        }
      case p: CMap =>
        b match {
          case q: CMap =>
            p.weight == q.weight && p.depth == q.depth && p.entries.size == q.entries.size &&
            sameEntries(p.entries.iterator, q.entries.iterator)
          case _ => false
        }
      case CInt(m) =>
        b match {
          case CInt(n) => m.equals(n)
          case _       => false
        }
      case _ => sameScalar(a, b)
    })

  /**
   * Whether two arrays of one size have the same elements. One of at most [[ReadByIndex]] elements is one flat array
   * inside its `Vector`, read by index; a larger one is read by iterators, which take each leaf array in turn instead of
   * descending the tree for every element (as `Vector`'s own `sameElements` does).
   */
  private def sameItems(xs: Vector[CanonicalValue], ys: Vector[CanonicalValue]): Boolean =
    if (xs.size <= ReadByIndex) sameAt(xs, ys, 0) else sameFrom(xs.iterator, ys.iterator)

  private final val ReadByIndex = 32

  /** Whether the elements of two arrays of one size are the same from position `i` on. */
  @tailrec
  private def sameAt(xs: Vector[CanonicalValue], ys: Vector[CanonicalValue], i: Int): Boolean =
    i >= xs.size || (same(xs(i), ys(i)) && sameAt(xs, ys, i + 1))

  /** Whether the rest of two arrays' elements, as many in each and read in step, are the same. */
  @tailrec
  private def sameFrom(xs: Iterator[CanonicalValue], ys: Iterator[CanonicalValue]): Boolean =
    !xs.hasNext || (same(xs.next(), ys.next()) && sameFrom(xs, ys))

  /**
   * Whether the rest of two maps' entries, as many in each and read in step in their keys' order, have the same keys
   * and values. The trees are read in place: a copy of the entries would cost more than comparing them.
   */
  @tailrec
  private def sameEntries(xs: Iterator[(String, CanonicalValue)], ys: Iterator[(String, CanonicalValue)]): Boolean =
    !xs.hasNext || {
      val (k, x) = xs.next()
      val (l, y) = ys.next()
      k.equals(l) && same(x, y) && sameEntries(xs, ys)
    }

  /**
   * Whether `x` and `y` are equal scalars of one kind, for the kinds [[same]] does not compare itself (it compares
   * containers and integers, the commonest leaves, without a call).
   */
  private def sameScalar(x: CanonicalValue, y: CanonicalValue): Boolean =
    x match {
      // compared by `same` before it calls this; kept total, so it answers for any pair
      case CArray(_) | CMap(_) | CInt(_) => same(x, y)
      case CText(s) =>
        y match {
          case CText(t) => s.equals(t)
          case _        => false
        }
      case CBytes(s) =>
        y match {
          case CBytes(t) => s.equals(t)
          case _         => false
        }
      case CRational(p) =>
        y match {
          case CRational(q) => p.numerator.equals(q.numerator) && p.denominator.equals(q.denominator)
          case _            => false
        }
      case CBool(p) =>
        y match {
          case CBool(q) => p == q
          case _        => false
        }
      case CNull => y eq CNull
    }

  private def withinDepth[A <: CanonicalValue](v: A): Either[CanonicalError, A] =
    Either.cond(v.depth <= MaxDepth, v, CanonicalError.DepthExceeded(MaxDepth))

  /**
   * One insertion per entry, in input order: `acc` holds every key so far, null-valued ones too (a repeat of one is
   * still a duplicate), and the weight, node count and depth counts of the rest. The nulls are dropped at the end.
   */
  @tailrec
  private def collect(
    entries: List[(String, CanonicalValue)],
    keys:    KeyOrder,
    acc:     CanonicalEntries[CanonicalValue],
    depths:  TreeMap[Int, Int],
    weight:  Long,
    nodes:   Long
  ): Either[CanonicalError, CMap] =
    entries match {
      case Nil => (new MapNode(acc.filter { case (_, v) => v != CNull }, keys, depths, weight, nodes): CMap).asRight
      case (k, v) :: rest =>
        val next = acc.updated(k, v)
        if (next.size == acc.size) CanonicalError.DuplicateKey(Preview.of(k)).asLeft
        else {
          val length = keys.measure(k)
          if (length < 0) CanonicalError.UnpairedSurrogate.asLeft
          else if (v == CNull) collect(rest, keys, next, depths, weight, nodes)
          else
            collect(
              rest,
              keys,
              next,
              counted(depths, v.depth, 1),
              Weight.add(weight, Weight.add(1L + length, v.weight)),
              Weight.add(nodes, Weight.add(1L, v.nodes))
            )
        }
    }
}

private[canonical] object Weight {

  /** Weights saturate here (`canonical-max-weight`, 2^63 - 1), never wrap. */
  val Max: Long = xyz.kd5ujc.models.limits.CanonicalMaxWeight

  def add(a: Long, b: Long): Long = if (a > Max - b) Max else a + b

  /** `a` taken `n` times, both non-negative, saturating at [[Max]]. */
  def times(a: Long, n: Long): Long = if (n <= 0L || a == 0L) 0L else if (a > Max / n) Max else a * n
}

/** UTF-16 well-formedness: every surrogate is part of a high/low pair. */
private[canonical] object Utf16 {

  def isWellFormed(s: String): Boolean = check(s, 0)

  /** The UTF-8 length of `s`, or -1 when it holds an unpaired surrogate: [[isWellFormed]] and [[utf8Length]] in one pass. */
  def measure(s: String): Long = measured(s, 0, 0L)

  @tailrec
  private def measured(s: String, i: Int, acc: Long): Long =
    if (i >= s.length) acc
    else {
      val c = s.charAt(i)
      if (Character.isHighSurrogate(c))
        if (i + 1 < s.length && Character.isLowSurrogate(s.charAt(i + 1))) measured(s, i + 2, acc + 4) else -1L
      else if (Character.isLowSurrogate(c)) -1L
      else measured(s, i + 1, acc + (if (c < 0x80) 1 else if (c < 0x800) 2 else 3))
    }

  /**
   * The length an encoder charges a text before checking it (canonical-encoding.md section 2): its UTF-8 length, a
   * surrogate pair 4 bytes, and each unpaired surrogate 3, the length of its code unit's three-byte form, as TypeScript
   * charges one, so a text is charged the same whether its check then passes or refuses it.
   */
  def chargedLength(s: String): Long = charged(s, 0, 0L)

  @tailrec
  private def charged(s: String, i: Int, acc: Long): Long =
    if (i >= s.length) acc
    else {
      val c = s.charAt(i)
      if (Character.isHighSurrogate(c) && i + 1 < s.length && Character.isLowSurrogate(s.charAt(i + 1))) charged(s, i + 2, acc + 4)
      else charged(s, i + 1, acc + (if (c < 0x80) 1 else if (c < 0x800) 2 else 3))
    }

  /** The UTF-8 length of well-formed text, without encoding it: a surrogate pair is 4 bytes. */
  def utf8Length(s: String): Long = utf8(s, 0, s.length, 0L)

  /** [[utf8Length]] of `s`'s units from `from` until `until`, a range that splits no surrogate pair. */
  def utf8Length(s: String, from: Int, until: Int): Long = utf8(s, from, until, 0L)

  @tailrec
  private def utf8(s: String, i: Int, until: Int, acc: Long): Long =
    if (i >= until) acc
    else {
      val c = s.charAt(i)
      val n = if (c < 0x80) 1 else if (c < 0x800) 2 else if (Character.isHighSurrogate(c)) 4 else if (Character.isLowSurrogate(c)) 0 else 3
      utf8(s, i + 1, until, acc + n)
    }

  @tailrec
  private def check(s: String, i: Int): Boolean =
    if (i >= s.length) true
    else {
      val c = s.charAt(i)
      if (Character.isHighSurrogate(c))
        i + 1 < s.length && Character.isLowSurrogate(s.charAt(i + 1)) && check(s, i + 2)
      else !Character.isLowSurrogate(c) && check(s, i + 1)
    }
}
