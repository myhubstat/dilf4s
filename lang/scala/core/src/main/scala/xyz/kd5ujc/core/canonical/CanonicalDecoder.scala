package xyz.kd5ujc.core.canonical

import cats.Eval
import cats.data.EitherT
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.models.codec_errors.{CodecMisuse, PathSegment}

import scodec.bits.ByteVector

/**
 * Why a canonical value is not an `A`, and where: `path` runs from the root, each step a map key (previewed: it may be
 * the caller's) or an array index ([[PathSegment]]), so a key `"[3]"` and the index 3 are told apart; the path holds at
 * most `MaxDepth` steps, however long the keys. `reason` quotes caller input only through a [[Preview]]
 * (docs/specs/conformance.md §8).
 */
final case class DecodeFailure(path: List[PathSegment], reason: DecodeReason) {

  /** This failure one level further down, under `segment`. */
  def at(segment: PathSegment): DecodeFailure = copy(path = segment :: path)

  /** This failure under the map key `key`, previewed. */
  def atKey(key: String): DecodeFailure = at(PathSegment.Key(Preview.of(key)))

  /** This failure under the array index `index`. */
  def atIndex(index: Int): DecodeFailure = at(PathSegment.Index(index.toLong))

  def message: String = s"${if (path.isEmpty) "<root>" else path.map(DecodeFailure.short).mkString(".")}: ${reason.message}"
}

object DecodeFailure {

  /** The most path segments a decode refusal's wire form keeps (`decode-refusal` in `codec-errors.cddl`). */
  val MaxWirePath: Int = 16

  /** A segment as a message shows it: a key's short preview, an index as `[i]`. */
  def short(segment: PathSegment): String = segment match {
    case PathSegment.Key(key)     => key.short
    case PathSegment.Index(index) => s"[$index]"
  }
}

/**
 * Reads a typed value back out of the canonical data model. Decoders check **shape** (types, ranges, sizes, the
 * exact set of map keys); domain invariants that the shape cannot express belong to the domain decoder.
 *
 * A decoder built from others (a record's fields, an array's elements, a map's values, a choice's alternatives, a
 * reference, a mapped decoder) reads them on a stack of its own ([[CanonicalDecoder.Decoded]]), each when it is
 * reached, as the encoders encode ([[Codec.Encoded]]): a value that holds its own kind, as deep as the depth bound,
 * takes no host stack per level, and neither does a decoder mapped or deferred many times over (conformance.md
 * section 4). A decoder given by its [[decode]] alone reads the value whole.
 */
trait CanonicalDecoder[A] {
  def decode(value: CanonicalValue): Either[DecodeFailure, A]

  /**
   * [[decode]] as a step of a decoding's own stack: a decoder built from parts reads each part when the decoding
   * reaches it, never on the host's stack; one given by its [[decode]] alone reads the value whole, here.
   */
  protected[canonical] def decoding(value: CanonicalValue): CanonicalDecoder.Decoded[A] = EitherT.fromEither(decode(value))

  /** The misuse it was built with itself (size bounds outside [[CanonicalDecoder.sizeBounds]], no kinds), never a part's. */
  protected[canonical] def ownMisuse: Option[CodecMisuse] = None

  /** The decoders it is built from, a reference's target among them, followed only when they are asked for. */
  protected[canonical] def parts: List[CanonicalDecoder[?]] = Nil

  /**
   * The decoder's misuse, known from how it was built, never from a value: its own or that of any decoder it reaches
   * through its parts, a reference followed. A decoder built from a misused one ([[map]], [[emap]],
   * [[CanonicalDecoder.vector]], [[CanonicalDecoder.family]], a [[Codec.defer]]red one) is misused as it is, so no empty
   * array hides it; each refuses it before reading any value. Found when first asked, never when built, so a reference
   * is resolved only once construction is over, in one pass that visits each decoder once, so a cycle ends.
   */
  final lazy val misuse: Option[CodecMisuse] = CanonicalDecoder.reached(this)

  /**
   * [[decoding]] as a part of a decoder that has already refused the misuse this one reaches, which is part of its own:
   * a decoder built from parts ([[CanonicalDecoder.carrying]]) refuses it once, before it reads a value, and reads its
   * parts with this, so a first use checks each decoder once, never once more per decoder built around it.
   */
  protected[canonical] def decodeUnchecked(value: CanonicalValue): CanonicalDecoder.Decoded[A] = decoding(value)

  final def emap[B](f: A => Either[DecodeReason, B]): CanonicalDecoder[B] =
    CanonicalDecoder.carrying(List(this))(v => decodeUnchecked(v).subflatMap(a => f(a).leftMap(DecodeFailure(Nil, _))))
  final def map[B](f: A => B): CanonicalDecoder[B] =
    CanonicalDecoder.carrying(List(this))(v => decodeUnchecked(v).map(f))
}

object CanonicalDecoder {

  def apply[A](implicit D: CanonicalDecoder[A]): CanonicalDecoder[A] = D

  /**
   * A decoding, run on a stack of its own ([[cats.Eval]]): a decoder's parts are read as it runs, each when it is
   * reached, never as the decoding is built, so a value holding its own kind takes no host stack per level.
   */
  type Decoded[A] = EitherT[Eval, DecodeFailure, A]

  /** `a`, decoded: what a record of no fields, or a kind of none, decodes to. */
  def decoded[A](a: A): Decoded[A] = EitherT.rightT(a)

  /** `result`, a whole value's decoding, as a step of a decoding. */
  def lifted[A](result: Either[DecodeFailure, A]): Decoded[A] = EitherT.fromEither(result)

  private def fail[A](reason: DecodeReason): Either[DecodeFailure, A] = DecodeFailure(Nil, reason).asLeft

  private[canonical] def failed[A](failure: DecodeFailure): Decoded[A] = EitherT.leftT(failure)

  /** `decoding` as a step of the decoding's own stack, built only when the decoding reaches it. */
  private def deferred[A](decoding: => Decoded[A]): Decoded[A] = EitherT(Eval.defer(decoding.value))

  /** The decoder of `read`, which reads its parts with [[CanonicalDecoder.decoding]] as a step of its own stack. */
  private[canonical] def stepped[A](read: CanonicalValue => Decoded[A]): CanonicalDecoder[A] =
    new CanonicalDecoder[A] {
      override protected[canonical] def decoding(value: CanonicalValue): Decoded[A] = deferred(read(value))
      def decode(value:                                 CanonicalValue): Either[DecodeFailure, A] = decoding(value).value.value
    }

  /**
   * Each of `xs` through `f`, in order, stopping at the first refusal: a step at a time, each read only once the one
   * before it is, so a refusal reads nothing after it and a long array takes no host stack.
   */
  private[canonical] def each[X, B](xs: Vector[X])(f: (X, Int) => Decoded[B]): Decoded[Vector[B]] = {
    def from(i: Int, done: Vector[B]): Decoded[Vector[B]] =
      if (i == xs.size) decoded(done) else f(xs(i), i).flatMap(b => from(i + 1, done :+ b))
    deferred(from(0, Vector.empty))
  }

  /**
   * Each of `m`'s values through `f` under its key, in the canonical order of the encoded keys (the order a reader of
   * the encoded map meets them in, as Rust's and Go's decoders take them), stopping at the first refusal, as [[each]]:
   * the entries are taken one at a time, so a refusal decodes none after it. A map keeps its keys in UTF-16 order
   * ([[KeyOrder]]), and which key the encoding writes first is known only once every key is measured, so the keys are
   * measured once and heaped ([[EncodedOrder]]: a linear build), and each is taken from the heap as its value is
   * reached: the first `k` values of `n` cost `O(n + k log n)` key comparisons.
   */
  private[canonical] def entries[X, B](m: CanonicalEntries[X])(f: (String, X) => Decoded[B]): Decoded[CanonicalEntries[B]] = {
    def from(rest: LazyList[(String, X)], done: Vector[(String, B)]): Decoded[Vector[(String, B)]] =
      rest.headOption.fold(decoded(done)) { case (k, x) => f(k, x).flatMap(b => from(rest.drop(1), done :+ (k -> b))) }
    deferred(from(EncodedOrder.of(m.iterator), Vector.empty)).map(CanonicalEntries.insertedLike(m, _))
  }

  private def expected[A](what: ValueKind, v: CanonicalValue): Either[DecodeFailure, A] =
    fail(DecodeReason.ExpectedType(Vector(what), ValueKind.of(v)))

  implicit val bool: CanonicalDecoder[Boolean] = {
    case CBool(b) => b.asRight
    case other    => expected(ValueKind.Bool, other)
  }

  implicit val int: CanonicalDecoder[BigInt] = {
    case CInt(i) => i.asRight
    case other   => expected(ValueKind.Int, other)
  }

  implicit val bytes: CanonicalDecoder[ByteVector] = {
    case CBytes(b) => b.asRight
    case other     => expected(ValueKind.Bytes, other)
  }

  implicit val text: CanonicalDecoder[String] = {
    case CText(s) => s.asRight
    case other    => expected(ValueKind.Text, other)
  }

  /** An integer in `lo..hi` inclusive (`uint` is `intRange(0, None)`). A refusal names its size, never its digits. */
  def intRange(lo: Option[BigInt], hi: Option[BigInt]): CanonicalDecoder[BigInt] =
    int.emap(i =>
      Either.cond(
        lo.forall(i >= _) && hi.forall(i <= _),
        i,
        DecodeReason.IntegerRange(i.signum < 0, MagnitudeBits.of(i), lo.map(IntegerBound.of), hi.map(IntegerBound.of))
      )
    )

  /** CDDL `uint` (RFC 8610 major type 0): 0..2^64-1. [[int]] stays the whole numeric domain's integers. */
  val uint: CanonicalDecoder[BigInt] = intRange(Some(BigInt(0)), Some((BigInt(1) << 64) - 1))
  def intIn(lo:  Int, hi:  Int): CanonicalDecoder[Int] = intRange(Some(BigInt(lo)), Some(BigInt(hi))).map(_.toInt)
  def longIn(lo: Long, hi: Long): CanonicalDecoder[Long] = intRange(Some(BigInt(lo)), Some(BigInt(hi))).map(_.toLong)

  /**
   * Whether `lo` and `hi` are a schema's size bounds: 0 <= `lo` <= `hi` <= [[Cbor.MaxEncodedBytes]] (`hi` unbounded
   * when absent, `lo` then at most the ceiling). Any other is the codec's own misuse, `schemaSizeBounds`, refused before
   * any value is read, as in every SDK (conformance.md section 6).
   */
  private[canonical] def sizeBounds(lo: Long, hi: Option[Long]): Boolean =
    lo >= 0 && lo <= hi.getOrElse(Cbor.MaxEncodedBytes.toLong) && hi.forall(_ <= Cbor.MaxEncodedBytes)

  /** A decoder misused as `how` ([[CanonicalDecoder.misuse]]): it refuses every value as that, before reading it. */
  def misused[A](how: CodecMisuse): CanonicalDecoder[A] = new CanonicalDecoder[A] {
    def decode(value: CanonicalValue): Either[DecodeFailure, A] = fail(DecodeReason.Misuse(how))
    override protected[canonical] def ownMisuse: Option[CodecMisuse] = Some(how)
  }

  /**
   * `read`, built from `from` (asked for only when its misuse is): it refuses its `own` misuse, then the misuse they
   * reach, before it reads a value, and `read` reads them unchecked ([[CanonicalDecoder.decodeUnchecked]]), as a step of
   * its own stack.
   */
  private[canonical] def carrying[A](from: => List[CanonicalDecoder[?]], own: => Option[CodecMisuse] = None)(
    read: CanonicalValue => Decoded[A]
  ): CanonicalDecoder[A] =
    new CanonicalDecoder[A] {
      override protected[canonical] def ownMisuse: Option[CodecMisuse] = own
      override protected[canonical] def parts: List[CanonicalDecoder[?]] = from
      override protected[canonical] def decodeUnchecked(value: CanonicalValue): Decoded[A] = deferred(read(value))
      override protected[canonical] def decoding(value: CanonicalValue): Decoded[A] =
        misuse.fold(decodeUnchecked(value))(m => failed(DecodeFailure(Nil, DecodeReason.Misuse(m))))
      def decode(value: CanonicalValue): Either[DecodeFailure, A] = decoding(value).value.value
    }

  /** [[CanonicalDecoder.misuse]]: the first own misuse of a decoder `d` reaches, each visited once. */
  private def reached(d: CanonicalDecoder[?]): Option[CodecMisuse] = {
    @scala.annotation.tailrec
    def go(pending: List[CanonicalDecoder[?]], seen: Set[CanonicalDecoder[?]]): Option[CodecMisuse] = pending match {
      case Nil                           => None
      case p :: rest if seen.contains(p) => go(rest, seen)
      case p :: rest =>
        p.ownMisuse match {
          case None  => go(p.parts ++ rest, seen + p)
          case found => found
        }
    }
    go(List(d), Set.empty)
  }

  /** The refusal of a codec's own size bounds ([[sizeBounds]]), whatever value it is given. */
  private def boundsMisuse[A]: CanonicalDecoder[A] = misused(CodecMisuse.SchemaSizeBounds)

  /**
   * A byte string of `lo` to `hi` bytes (`hi` unbounded when absent). Bounds other than [[sizeBounds]]'s are the
   * codec's misuse; within them, each is at most [[Cbor.MaxEncodedBytes]], an `Int`.
   */
  def sizedBytes(lo: Long, hi: Option[Long]): CanonicalDecoder[ByteVector] =
    if (!sizeBounds(lo, hi)) boundsMisuse
    else bytes.emap(b => Either.cond(b.size >= lo && hi.forall(b.size <= _), b, DecodeReason.ByteLength(b.size, lo.toInt, hi.map(_.toInt))))

  /** Text whose UTF-8 encoding is `lo` to `hi` bytes long (RFC 8610 `.size` on a text string counts bytes). */
  def sizedText(lo: Int, hi: Option[Int]): CanonicalDecoder[String] =
    if (!sizeBounds(lo.toLong, hi.map(_.toLong))) boundsMisuse
    else
      text.emap { s =>
        val n = Utf16.utf8Length(s)
        Either.cond(n >= lo && hi.forall(n <= _), s, DecodeReason.TextLength(n, lo, hi))
      }

  /**
   * A homogeneous array with at least `min` and at most `max` elements; failures name the index. Bounds other than
   * [[sizeBounds]]'s, or a misused element decoder, are its misuse.
   */
  def vector[A](min: Int, max: Option[Int])(implicit D: CanonicalDecoder[A]): CanonicalDecoder[Vector[A]] =
    if (!sizeBounds(min.toLong, max.map(_.toLong))) boundsMisuse else carrying(List(D))(elements(min, max))

  /** [[vector]] once its bounds are sizes. */
  private def elements[A](min: Int, max: Option[Int])(implicit D: CanonicalDecoder[A]): CanonicalValue => Decoded[Vector[A]] = {
    case CArray(values) =>
      if (values.size < min || max.exists(values.size > _))
        lifted(fail(DecodeReason.ArrayLength(values.size, min, max)))
      else each(values)((v, i) => D.decodeUnchecked(v).leftMap(_.atIndex(i)))
    case other => lifted(expected(ValueKind.Array, other))
  }

  /**
   * The fields of a map with exactly the given keys allowed; unknown keys are rejected. A field's misused decoder is
   * refused at its key before the field is looked up, so an absent field never hides it.
   */
  final class Fields private[CanonicalDecoder] (entries: CanonicalEntries[CanonicalValue]) {

    /** The field at `key`, read as a step of the record's decoding: absent, `MissingKey`. */
    def required[A](key: String)(implicit D: CanonicalDecoder[A]): Decoded[A] =
      lifted(misusedAt(key, D)).flatMap { _ =>
        entries
          .get(key)
          .fold(failed[A](DecodeFailure(Nil, DecodeReason.MissingKey(Preview.of(key)))))(v => D.decoding(v).leftMap(_.atKey(key)))
      }

    /** The field at `key`, if present, read as a step of the record's decoding. */
    def optional[A](key: String)(implicit D: CanonicalDecoder[A]): Decoded[Option[A]] =
      lifted(misusedAt(key, D)).flatMap(_ => entries.get(key).traverse(v => D.decoding(v).leftMap(_.atKey(key))))
  }

  /** A field's decoder's misuse, refused at its key, as a value it is given would be. */
  private def misusedAt(key: String, D: CanonicalDecoder[?]): Either[DecodeFailure, Unit] =
    D.misuse.fold(().asRight[DecodeFailure])(m => DecodeFailure(Nil, DecodeReason.Misuse(m)).atKey(key).asLeft)

  /**
   * The map's keys are only compared, never hashed: `allowed` becomes a key set in the map's order (a name listed twice
   * counts once), and every key of the map is looked up in it. A refusal counts the unknown keys and previews the first
   * in canonical order (shorter UTF-8 first, then by code point, as every SDK iterates a map), in linear passes; it never
   * lists them.
   */
  def record[A](allowed: Iterable[String])(f: Fields => Decoded[A]): CanonicalDecoder[A] = stepped {
    case CMap(entries) =>
      val known = CanonicalKeys.like(entries, allowed)
      val unknown = entries.keysIterator.count(k => !known.contains(k))
      if (unknown > 0) {
        val first = entries.keysIterator.filterNot(k => known.contains(k)).minOption(using CanonicalEntries.EncodedKeyOrder).getOrElse("")
        lifted(fail(DecodeReason.UnknownKeys(unknown, Preview.of(first))))
      } else f(new Fields(entries))
    case other => lifted(expected(ValueKind.Map, other))
  }

  /**
   * An error family's decoder: a map whose `"kind"` is one of `kinds`, read by that kind's decoder. The kind is checked
   * first, cheapest first (a map, the key present, a text, one of the kinds), as the allowed keys depend on it; the
   * kinds are compared, never hashed. A family of no kinds is the codec's own misuse (no cases, the same tag in every
   * SDK), and a kind's misused decoder is the family's: both refused before the value is read, so no kind the value
   * does not name hides it.
   */
  def family[A](kinds: (String, CanonicalDecoder[A])*): CanonicalDecoder[A] =
    if (kinds.isEmpty) misused(CodecMisuse.SchemaCases) else carrying(kinds.map(_._2).toList)(cases(kinds))

  /** [[family]] once its kinds' misuse is refused. */
  private def cases[A](kinds: Seq[(String, CanonicalDecoder[A])]): CanonicalValue => Decoded[A] = {
    case v @ CMap(entries) =>
      entries.get("kind") match {
        case None => lifted(fail(DecodeReason.MissingKey(Preview.of("kind"))))
        case Some(CText(k)) =>
          kinds.collectFirst { case (`k`, d) => d }
            .fold(
              failed[A](DecodeFailure(List(PathSegment.Key(Preview.of("kind"))), DecodeReason.UnknownTextAlternative(Preview.of(k))))
            )(_.decodeUnchecked(v))
        case Some(other) =>
          failed(
            DecodeFailure(
              List(PathSegment.Key(Preview.of("kind"))),
              DecodeReason.ExpectedType(Vector(ValueKind.Text), ValueKind.of(other))
            )
          )
      }
    case other => lifted(expected(ValueKind.Map, other))
  }

  /** The keys present in a map value, for choosing between record alternatives. */
  def keysOf(value: CanonicalValue): Option[CanonicalKeys] = value match {
    case CMap(entries) => Some(entries.keySet)
    case _             => None
  }
}
