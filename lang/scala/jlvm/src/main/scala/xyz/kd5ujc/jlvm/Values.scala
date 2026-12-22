package xyz.kd5ujc.jlvm

import cats.syntax.all._

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor, CodePointOrder, ValueKind}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.numerics.Ratio

import scodec.bits.ByteVector

/** Value-level semantics shared by every operation (docs/specs/jlvm.md): truthiness, numbers, equality, ordering. */
object Values {

  /** JsonLogic truthiness as metakit defines it: null, false, 0, "", empty bytes, [] and {} are falsy. */
  def truthy(v: CanonicalValue): Boolean = v match {
    case CNull        => false
    case CBool(b)     => b
    case CInt(i)      => i != 0
    case CRational(_) => true
    case CText(s)     => s.nonEmpty
    case CBytes(b)    => b.nonEmpty
    case CArray(vs)   => vs.nonEmpty
    case CMap(m)      => m.nonEmpty
  }

  /**
   * The largest number, in bits of the numerator and of the denominator. Every number an operation reads or produces is
   * checked, so arithmetic (including the gcd that keeps rationals reduced) works on bounded operands and its cost is
   * a constant the gas schedule can price.
   */
  val MaxNumberBits: Int = xyz.kd5ujc.models.limits.JlvmMaxNumberBits

  /** The largest [[CanonicalValue.weight]] an operation may produce: bounds memory and the cost of later traversals. */
  val MaxWeight: Long = xyz.kd5ujc.models.limits.JlvmMaxValueWeight

  /**
   * The most elements `unique` reads, and `intersect` reads in each of its arrays: the bound their per-element rates are
   * priced to cover (jlvm.md section 2).
   */
  val MaxDedupElements: Int = xyz.kd5ujc.models.limits.JlvmMaxDedupElements

  def number(v: CanonicalValue): Option[Ratio] = v match {
    case CInt(i)      => Some(Ratio.integer(i))
    case CRational(r) => Some(r)
    case _            => None
  }

  private def fits(r: Ratio): Boolean = r.numerator.bitLength <= MaxNumberBits && r.denominator.bitLength <= MaxNumberBits

  private def tooLarge(op: Op): JlvmError = JlvmError.Limit(LimitReason.NumberBits(op, MaxNumberBits))

  /** A number operand, within [[MaxNumberBits]]. */
  def numeric(op: Op, v: CanonicalValue): Either[JlvmError, Ratio] =
    number(v)
      .toRight(JlvmError.Type(op, TypeReason.Expected(Vector(ValueKind.Int, ValueKind.Rational), ValueKind.of(v))))
      .flatMap(r => Either.cond(fits(r), r, tooLarge(op)))

  /** An integer operand, within [[MaxNumberBits]]. */
  def integer(op: Op, v: CanonicalValue): Either[JlvmError, BigInt] =
    v match {
      case CInt(i) => Either.cond(i.bitLength <= MaxNumberBits, i, tooLarge(op))
      case other   => JlvmError.Type(op, TypeReason.Expected(Vector(ValueKind.Int), ValueKind.of(other))).asLeft
    }

  /**
   * A number result, within [[MaxNumberBits]]: far inside the data model's integer and rational bounds (33219 bits),
   * so the constructor's refusal is never reached, and would be the same `Limit`.
   */
  def num(op: Op, r: Ratio): Either[JlvmError, CanonicalValue] =
    if (fits(r)) CanonicalValue.number(r).leftMap(e => JlvmError.Limit(LimitReason.Canonical(Construct.Operation(op), e)))
    else tooLarge(op).asLeft

  /** An integer result, within [[MaxNumberBits]], as [[num]]. */
  def int(op: Op, i: BigInt): Either[JlvmError, CanonicalValue] =
    if (i.bitLength <= MaxNumberBits) CanonicalValue.int(i).leftMap(e => JlvmError.Limit(LimitReason.Canonical(Construct.Operation(op), e)))
    else tooLarge(op).asLeft

  /** A count or a length: a `Long`, so always within every bound. */
  def count(n: Long): CanonicalValue = CInt(n)

  def bool(b: Boolean): CanonicalValue = CBool(b)

  def bounded(op: Op, v: CanonicalValue): Either[JlvmError, CanonicalValue] = bounded(Construct.Operation(op), v)

  /** `where` names the construct in error messages: an operation's wire name, or `array` / `object` for literals. */
  def bounded(where: Construct, v: CanonicalValue): Either[JlvmError, CanonicalValue] =
    Either.cond(v.weight <= MaxWeight, v, JlvmError.Limit(LimitReason.ValueWeight(where, MaxWeight)))

  def text(op: Op, s: String): Either[JlvmError, CanonicalValue] = checked(op, CanonicalValue.text(s))

  /** A text result `op` made, refused as [[text]] refuses one (`ResultText`), then bounded. */
  def checked(op: Op, t: Either[CanonicalError, CText]): Either[JlvmError, CanonicalValue] =
    t.leftMap(e => JlvmError.Type(op, TypeReason.ResultText(e))).flatMap(bounded(op, _))

  def array(op: Op, vs: Vector[CanonicalValue]): Either[JlvmError, CanonicalValue] = array(Construct.Operation(op), vs)

  def array(where: Construct, vs: Vector[CanonicalValue]): Either[JlvmError, CanonicalValue] =
    CanonicalValue.array(vs).leftMap(e => JlvmError.Limit(LimitReason.Canonical(where, e))).flatMap(bounded(where, _))

  def map(op: Op, entries: Iterable[(String, CanonicalValue)]): Either[JlvmError, CanonicalValue] = map(Construct.Operation(op), entries)

  def map(where: Construct, entries: Iterable[(String, CanonicalValue)]): Either[JlvmError, CanonicalValue] =
    CanonicalValue.map(entries).leftMap(e => JlvmError.Limit(LimitReason.Canonical(where, e))).flatMap(bounded(where, _))

  /** A map of keys checked and ordered once (a program's literal keys) to `values`: no key is compared or rescanned. */
  def shaped(where: Construct, shape: MapShape, values: Vector[CanonicalValue]): Either[JlvmError, CanonicalValue] =
    CanonicalValue.shapedMap(shape, values).leftMap(e => JlvmError.Limit(LimitReason.Canonical(where, e))).flatMap(bounded(where, _))

  /**
   * The value at `path` from its segment `from` ([[PathSegment]]); anything absent is null. Segments are read by
   * position, so a step builds no shorter path.
   */
  @tailrec
  def at[S: PathSegment](v: CanonicalValue, path: Vector[S], from: Int = 0): CanonicalValue =
    if (from >= path.length) v
    else
      step(v, path(from)) match {
        case CNull => CNull
        case next  => at(next, path, from + 1)
      }

  /** The value `s` names in `v`: in an object its key, in an array its element; null if there is none. */
  def step[S](v: CanonicalValue, s: S)(using segment: PathSegment[S]): CanonicalValue =
    v match {
      case CMap(m)    => m.getOrElse(segment.key(s), CNull)
      case CArray(vs) => segment.element(vs, s)
      case _          => CNull
    }

  /** An index has at most nine digits, so it fits an `Int`. */
  private val IndexDigits = 9

  /** The largest index, written or computed: nine digits. */
  private val MaxIndex = 999999999

  /** Whether an integer path segment can index an array: from 0 to [[MaxIndex]], as a written index can. */
  private[jlvm] def indexable(i: BigInt): Boolean = i.isValidInt && i.signum >= 0 && i.toInt <= MaxIndex

  /** The element at `seg` read as a decimal index without leading zeros, digit by digit; anything else is null. */
  private[jlvm] def element(vs: Vector[CanonicalValue], seg: String): CanonicalValue = {
    @tailrec
    def go(i: Int, index: Int): CanonicalValue =
      if (i < seg.length) {
        val digit = seg.charAt(i) - '0'
        if (digit < 0 || digit > 9) CNull else go(i + 1, index * 10 + digit)
      } else if (index < vs.size) vs(index)
      else CNull
    if (seg.isEmpty || seg.length > IndexDigits || (seg.length > 1 && seg.charAt(0) == '0')) CNull else go(0, 0)
  }

  /** A byte string an operation made: flat ([[FlatBytes]]), so what reads it later never depends on how it was built. */
  def bytes(b: FlatBytes): CanonicalValue = CBytes(b)

  def bytesValue(op: Op, b: FlatBytes): Either[JlvmError, CanonicalValue] = bounded(op, bytes(b))

  /** The kind name reported by `typeof`. There is one number kind. */
  def kind(v: CanonicalValue): String = v match {
    case CNull                  => "null"
    case CBool(_)               => "boolean"
    case CInt(_) | CRational(_) => "number"
    case CText(_)               => "string"
    case CBytes(_)              => "bytes"
    case CArray(_)              => "array"
    case CMap(_)                => "object"
  }

  /**
   * Strict equality is structural equality of canonical values (`2.0` and `2` are the same number), walked by
   * [[CanonicalValue.same]]. Unlike the derived equality, it goes through no equality call site shared with every other
   * kind of value the process compares, whose profile those other comparisons decide.
   */
  def equal(a: CanonicalValue, b: CanonicalValue): Boolean = CanonicalValue.same(a, b)

  /** Text compares by Unicode code point; numbers numerically; anything else cannot be ordered. */
  def compare(op: Op, a: CanonicalValue, b: CanonicalValue): Either[JlvmError, Int] =
    (a, b) match {
      case (CText(x), CText(y))                            => compareCodePoints(x, y).asRight
      case _ if number(a).isDefined && number(b).isDefined => (numeric(op, a), numeric(op, b)).mapN(_.compare(_))
      case _ => JlvmError.Type(op, TypeReason.Ordering(ValueKind.of(a), ValueKind.of(b))).asLeft
    }

  /** What [[compare]] checks before it compares: both text, or both numbers within the bound, first then second. */
  def comparable(op: Op, a: CanonicalValue, b: CanonicalValue): Either[JlvmError, Unit] =
    (a, b) match {
      case (CText(_), CText(_))                            => ().asRight
      case _ if number(a).isDefined && number(b).isDefined => numeric(op, a).flatMap(_ => numeric(op, b)).void
      case _ => JlvmError.Type(op, TypeReason.Ordering(ValueKind.of(a), ValueKind.of(b))).asLeft
    }

  /** Code-point order, read as UTF-16 units ranked at the first difference (`CodePointOrder.rank`). */
  def compareCodePoints(x: String, y: String): Int = CodePointOrder.compare(x, y)

  def codePoints(s:       String): Vector[Int] = s.codePoints().toArray.toVector
  def fromCodePoints(cps: Vector[Int]): String = new String(cps.toArray, 0, cps.size)

  /**
   * ASCII case mapping (docs/specs/jlvm.md §2): `A`–`Z` and `a`–`z` swap, every other code point is unchanged. No UTF-16
   * unit of a supplementary code point is an ASCII letter, so mapping units maps code points.
   */
  def lower(s: String): String = s.map(c => if (c >= 'A' && c <= 'Z') (c + ('a' - 'A')).toChar else c)
  def upper(s: String): String = s.map(c => if (c >= 'a' && c <= 'z') (c - ('a' - 'A')).toChar else c)

  /**
   * The Unicode `White_Space` property (PropList.txt), listed explicitly: Java's `strip` omits no-break spaces, and
   * JavaScript's `trim` adds U+FEFF and omits U+0085, so neither is a portable definition. U+0009–U+000D, U+0020,
   * U+0085, U+00A0, U+1680, U+2000–U+200A, U+2028, U+2029, U+202F, U+205F and U+3000. All are in the Basic
   * Multilingual Plane.
   */
  private val WhiteSpace: Set[Int] =
    Set(0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000) ++ (0x2000 to 0x200a)

  /**
   * [[WhiteSpace]] as one bit per UTF-16 unit, 64 to a word: a unit is tested by one load and mask, with neither a
   * call nor a branch on which white space it is, so the compiled scan is the same whatever white space a text holds
   * (a branch per range was compiled for the white space seen first, and compiled again as texts of other white space
   * came).
   */
  private val WhiteSpaceWords: IArray[Long] = {
    val words = WhiteSpace.groupMapReduce(_ >>> 6)(c => 1L << c)(_ | _)
    IArray.tabulate(1 << 10)(words.getOrElse(_, 0L))
  }

  def isWhiteSpace(c: Int): Boolean = (c >>> 16) == 0 && isWhiteSpaceUnit(c.toChar)

  /** [[isWhiteSpace]] of a UTF-16 unit. */
  def isWhiteSpaceUnit(c: Char): Boolean = ((WhiteSpaceWords(c >>> 6) >>> c) & 1L) != 0L

  /**
   * Where `s` is left once Unicode `White_Space` is trimmed from both ends: the first unit kept, and the end of the
   * last. Every `White_Space` code point is a single UTF-16 unit and no surrogate is one, so testing units stops where
   * testing code points would.
   */
  def trimmedRange(s: String): (Int, Int) = {
    val from = forward(s, 0)
    (from, backward(s, s.length, from))
  }

  /**
   * How many units one call of a scan tests. A long scan is many short calls, so the JIT compiles the scanning loop
   * fully after a few texts; as one loop called once a `trim`, it ran in its profiling compilation, entering the full one
   * only part way through each scan, for as long as `trim` was called too seldom to compile it outright.
   */
  private[jlvm] val ScanStride = 256

  /** The first unit from `i` on that is not white space, or the length if none is: a stride at a time. */
  @tailrec
  private def forward(s: String, i: Int): Int = {
    val stop = if (s.length - i > ScanStride) i + ScanStride else s.length
    val j = spaceAfter(s, i, stop)
    if (j == stop && stop < s.length) forward(s, stop) else j
  }

  /** The first unit from `i` until `stop` that is not white space, or `stop`. */
  @tailrec
  private def spaceAfter(s: String, i: Int, stop: Int): Int =
    if (i < stop && isWhiteSpaceUnit(s.charAt(i))) spaceAfter(s, i + 1, stop) else i

  /** The end of the last unit before `j` and after `floor` that is not white space, or `floor`: a stride at a time. */
  @tailrec
  private def backward(s: String, j: Int, floor: Int): Int = {
    val stop = if (j - floor > ScanStride) j - ScanStride else floor
    val k = spaceBefore(s, j, stop)
    if (k == stop && stop > floor) backward(s, stop, floor) else k
  }

  /** The end of the last unit before `j` and after `stop` that is not white space, or `stop`. */
  @tailrec
  private def spaceBefore(s: String, j: Int, stop: Int): Int =
    if (j > stop && isWhiteSpaceUnit(s.charAt(j - 1))) spaceBefore(s, j - 1, stop) else j

  /** Trims Unicode `White_Space` from both ends ([[trimmedRange]]). */
  def trim(s: String): String = {
    val (from, until) = trimmedRange(s)
    s.substring(from, until)
  }

  /**
   * [[trim]] of text: its weight is measured over what is kept or what is trimmed, whichever is shorter
   * ([[CanonicalValue.slicedText]]), so neither long padding nor a long text is read again.
   */
  def trim(t: CText): Either[CanonicalError, CText] = {
    val (from, until) = trimmedRange(t.value)
    CanonicalValue.slicedText(t, from, until)
  }

  /**
   * The bits of a number's decimal expansion, bounded from its size alone: the numerator's bits for an integer; for a
   * terminating `p/q` with `q = 2^a 5^b`, the expansion is `p 2^(s-a) 5^(s-b)` with `s = max(a, b)`, at most
   * `bits(p) + log2(5) bits(q)` bits, bounded here by `bits(p) + 7 bits(q) / 3`. 0 for anything else.
   */
  def renderedBits(v: CanonicalValue): Long = v match {
    case CInt(i)      => i.bitLength.toLong
    case CRational(r) => r.numerator.bitLength.toLong + (7L * r.denominator.bitLength + 2) / 3
    case _            => 0L
  }

  // ---- an order for deduplicating

  /**
   * A typed key for deduplicating, with a comparison order retained for callers. The radix index reads text in place
   * and other payloads from one array, `encoding`'s own (a view of the whole array, so reading it never copies).
   * Numbers and compound values are canonically encoded once.
   */
  final case class SortKey(rank: Int, value: CanonicalValue, encoding: ByteVector) {
    private[jlvm] val radix: RadixIndex.Key = value match {
      case CNull    => RadixIndex.Key.empty(rank)
      case CBool(b) => RadixIndex.Key.flag(rank, b)
      case CText(s) => RadixIndex.Key.units(rank, s)
      case _        => RadixIndex.Key.octets(rank, encoding.toArrayUnsafe)
    }
  }

  private def unsigned(a: ByteVector, b: ByteVector): Int = java.util.Arrays.compareUnsigned(a.toArrayUnsafe, b.toArrayUnsafe)

  /** A comparison order consistent with equality; production membership uses the radix key. */
  given sortKeyOrder: Ordering[SortKey] = (a, b) =>
    if (a.rank != b.rank) Integer.compare(a.rank, b.rank)
    else
      (a.value, b.value) match {
        case (CBool(x), CBool(y))         => x.compare(y)
        case (CInt(x), CInt(y))           => x.compare(y)
        case (CRational(x), CRational(y)) => Ordering[(BigInt, BigInt)].compare((x.numerator, x.denominator), (y.numerator, y.denominator))
        case (CText(x), CText(y))         => x.compareTo(y)
        case _                            => unsigned(a.encoding, b.encoding)
      }

  /**
   * `v`'s sort key. An array's or a map's encoding is budgeted by its weight, which the operation has paid for: no
   * encoding is longer than `Cbor.EncodingPerWeight` bytes per unit of weight, so it is written at once, unmeasured,
   * and only an encoding past `Cbor.MaxEncodedBytes`, the JVM's largest array, is refused, as `TooLarge`; so is a byte
   * string longer than that, which is its own key.
   */
  def sortKey(v: CanonicalValue): Either[Cbor.TooLarge, SortKey] = {
    def encoded(rank: Int): Either[Cbor.TooLarge, SortKey] =
      // no overflow: a weight past the ceiling is the ceiling, which budgets past the ceiling all the same
      Cbor
        .encodeWithin(v, v.weight.min(Cbor.MaxEncodedBytes) * Cbor.EncodingPerWeight)
        // the key reads one whole array in place, so the encoding is copied out of the encoder's array, which is sized
        // by the weight and is usually the longer
        .map(e => SortKey(rank, v, ByteVector.view(e.toArrayUnsafe)))
    v match {
      case CNull        => SortKey(0, v, ByteVector.empty).asRight
      case CBool(_)     => SortKey(1, v, ByteVector.empty).asRight
      case CInt(_)      => encoded(2)
      case CRational(_) => encoded(3)
      case CText(_)     => SortKey(4, v, ByteVector.empty).asRight
      // a byte string is its own key, read as one array: one longer than the ceiling (a host's lazy view) is refused
      case CBytes(b) =>
        Either.cond(b.size <= Cbor.MaxEncodedBytes, SortKey(5, v, ByteVector.view(b.toArrayUnsafe)), Cbor.TooLarge(Cbor.MaxEncodedBytes))
      case CArray(_) => encoded(6)
      case CMap(_)   => encoded(7)
    }
  }

  /**
   * Keys and path segments are compared, and rendered in warnings, in time that grows with their length: each counts once
   * more per block of this many UTF-16 units. Names under a block cost what they always did.
   */
  val KeyBlock: Int = 32

  /** A path segment's count: 1, plus one per [[KeyBlock]] of its length. */
  def segmentCount(s: String): Long = 1L + s.length / KeyBlock

  /**
   * A map search ([[Search]]) pays once more per this many UTF-16 units of its key, at each level: a comparison reads
   * the keys' common prefix.
   */
  val SearchBlock: Int = 128

  /** Top-level size, for operations that only touch the outermost collection. */
  def elements(v: CanonicalValue): Long = v match {
    case CArray(vs) => vs.size.toLong
    case CMap(m)    => m.size.toLong
    case _          => 1L
  }

  /**
   * The first index at or after `from` where `needle` occurs in `haystack`, or -1: Knuth-Morris-Pratt, so the work is
   * linear in both lengths (a naive search is quadratic, which no linear gas charge could price). Inlined for each
   * representation, so every step is a direct read of a string or an array rather than a call through a function.
   */
  private inline def kmp(inline haystack: Int => Int, hayLength: Int, inline needle: Int => Int, needleLength: Int, from: Int): Int = {
    val fail = failure(needle, needleLength)

    @tailrec
    def search(i: Int, k: Int): Int =
      if (k == needleLength) i - k
      else if (i >= hayLength) -1
      else if (haystack(i) == needle(k)) search(i + 1, k + 1)
      else if (k > 0) search(i, fail(k - 1))
      else search(i + 1, 0)

    search(from, 0)
  }

  /**
   * The KMP failure function: for each prefix, the length of its longest proper prefix that is also a suffix. Each
   * entry reads earlier ones, so it is built in an array local to this call, which never escapes it (a persistent
   * vector of boxed integers made the search several times slower than its gas).
   */
  private inline def failure(inline needle: Int => Int, n: Int): Array[Int] = {
    val table = new Array[Int](n.max(1))

    @tailrec
    def build(i: Int, k: Int): Array[Int] =
      if (i >= n) table
      else if (needle(i) == needle(k)) { table(i) = k + 1; build(i + 1, k + 1) }
      else if (k > 0) build(i, table(k - 1))
      else { table(i) = 0; build(i + 1, 0) }

    build(1, 0)
  }

  def indexOf(haystack: String, needle: String, from: Int): Int =
    kmp(haystack.charAt(_).toInt, haystack.length, needle.charAt(_).toInt, needle.length, from)

  /** Flat operands, copied once into arrays: each step of the search is a direct array read. */
  def indexOf(haystack: FlatBytes, needle: FlatBytes): Long = {
    val (h, n) = (haystack.toArray, needle.toArray)
    kmp(h(_).toInt, h.length, n(_).toInt, n.length, 0).toLong
  }
}

/**
 * A data path's segment as a walk reads it ([[Values.at]]): the key it names in an object and the element it names in
 * an array. A written path's segments are text, an index being a decimal without leading zeros. A computed path's are
 * its own values, read as they are: text as written, and an integer naming the element at it in an array directly. An
 * integer is rendered as its decimal form only where text is compared or shown: an object's key, a callback frame's
 * name, a warning.
 */
trait PathSegment[S] {
  def key(s:      S): String
  def element(vs: Vector[CanonicalValue], s: S): CanonicalValue
}

object PathSegment {

  given PathSegment[String] = new PathSegment[String] {
    def key(s:      String): String = s
    def element(vs: Vector[CanonicalValue], s: String): CanonicalValue = Values.element(vs, s)
  }

  given PathSegment[CText | CInt] = new PathSegment[CText | CInt] {
    def key(s: CText | CInt): String = s match {
      case CText(t) => t
      case CInt(i)  => i.toString
    }
    def element(vs: Vector[CanonicalValue], s: CText | CInt): CanonicalValue = s match {
      case CText(t)                                            => Values.element(vs, t)
      case CInt(i) if Values.indexable(i) && i.toInt < vs.size => vs(i.toInt)
      case CInt(_)                                             => CNull
    }
  }

  /** The path as `var` writes it: its segments' keys joined by `.`. */
  def render[S](path: Vector[S])(using segment: PathSegment[S]): String = path.iterator.map(segment.key).mkString(".")
}
