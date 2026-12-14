package xyz.kd5ujc.core.canonical

import cats.syntax.all._

import scala.annotation.tailrec
import scala.collection.immutable.LinearSeq

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.models.codec_errors.CodecMisuse

import scodec.bits.ByteVector

/**
 * Both directions between `A` and the canonical data model, with the same shape constraints: encoding refuses any value
 * the decoder would reject, so a schema-described type can never encode to bytes outside its schema. This is the
 * runtime of the code generated from the CDDL schemas in `shared/schemas`.
 *
 * `encoding` writes a value at a nesting level and within a weight budget once the codec's misuse is refused:
 * [[encode]], [[encodeWithin]] and [[encodeAt]], the only ways to encode outside this package, refuse it first, however
 * the codec was built. A plain class, built by [[Codec.apply]] or [[Codec.leveled]]: no product element, extractor or
 * copy exposes `encoding`.
 */
final class Codec[A] private (
  private[canonical] val encoding: (A, Codec.Level) => Codec.Encoded,
  val decoder:                     CanonicalDecoder[A]
) {

  /** The codec's misuse, known from how it was built ([[CanonicalDecoder.misuse]]): both directions refuse it first. */
  def misuse: Option[CodecMisuse] = decoder.misuse

  /** `a` in the canonical data model, within [[Codec.DefaultEncodingWeight]] ([[encodeWithin]]). */
  def encode(a: A): Either[Codec.Refusal, CanonicalValue] = encodeWithin(a, Codec.DefaultEncodingWeight)

  /**
   * `a` in the canonical data model, if its value weighs at most `maxWeight` ([[CanonicalValue.weight]],
   * canonical-encoding.md section 2): the codec's misuse refused first, then `a` encoded from the root of an encoding of
   * that budget ([[Codec.Level.root]]), every node its value keeps charged as it is built, so a value heavier than the
   * budget is `TooLarge`, its limit the budget as applied, before more than the budget is built. A budget of 0 is 0,
   * which no value fits; one below 0 is 0; one past [[Cbor.MaxEncodedBytes]] is that ceiling.
   */
  def encodeWithin(a: A, maxWeight: Long): Either[Codec.Refusal, CanonicalValue] =
    misuse match {
      case None    => Codec.rooted(maxWeight)(deferred(a, _))
      case Some(m) => Codec.mismatch(SchemaReason.Misuse(m)).asLeft
    }

  /**
   * The encoding of a value at `level` (its nesting level and its encode's budget), the codec's misuse refused first, to
   * run ([[Codec.Encoded]]): a container refuses to open past [[CanonicalValue.MaxDepth]] before it encodes a child
   * ([[Codec.nested]]), so a model nested past it, however deep a caller built it, is `DepthExceeded`, and its children
   * are encoded as the run reaches them, the containers open above them held on the run's own stack, never the host's
   * (conformance.md section 4). A codec built with [[Codec.apply]] takes no level: it builds its value whole, which is
   * then charged.
   *
   * [[Codec.Level]] is opaque, reached only through [[Codec.Level.root]] and [[Codec.nested]].
   */
  def encodeAt(a: A, level: Codec.Level): Codec.Encoded =
    misuse match {
      case None    => deferred(a, level)
      case Some(m) => Codec.misuseRefused(m)
    }

  /**
   * The encoding of `a` at `level` as a step of the run, its misuse refused already by the codec that carries this one
   * ([[imap]], [[Codec.defer]], [[Codec.vector]], [[Codec.textMap]]), whose misuse is the first its parts reach: so each
   * misuse is found once, not again a level down.
   */
  private def deferred(a: A, level: Codec.Level): Codec.Encoded = Codec.stepped(encoding, a, level)

  def canonical: Canonical[A] = Canonical.instance(encode)

  /** This codec through `to` and `from`: its misuse, refused by the mapped codec's [[encodeAt]], and a deferred step. */
  def imap[B](to: A => B)(from: B => A): Codec[B] = Codec.leveled((b, level) => deferred(from(b), level), decoder.map(to))
}

object Codec {

  /**
   * The codec of `encoding` and `decoder`: its [[Codec.encode]] refuses the decoder's misuse before `encoding` runs.
   * `encoding` takes no level: a scalar's, or one that builds a value whole, which is charged its weight once it is
   * built (a null by its container, which keeps or drops it). A codec of a type that holds its own kind is built with
   * [[leveled]], so its children are encoded one level down.
   */
  def apply[A](encoding: A => Either[CanonicalError, CanonicalValue], decoder: CanonicalDecoder[A]): Codec[A] =
    new Codec((a, _) => encoding(a).fold(Node.Refused(_), Node.Whole(_)), decoder)

  /**
   * [[apply]], with an `encoding` given the value's level, which it passes on, through [[nested]], to its children. An
   * encoding is opaque ([[Encoded]]), built only from the codecs' own steps ([[Codec.encodeAt]], [[field]],
   * [[record]]), each of which charges what it builds: so no caller's encoding sees the run's tally, replaces it, or
   * builds a value that is not charged.
   */
  def leveled[A](encoding: (A, Level) => Encoded, decoder: CanonicalDecoder[A]): Codec[A] =
    new Codec(encoding, decoder)

  /**
   * Why a typed encoder refused a value (Rust's `ToCborError`): outside its schema or the data model
   * ([[CanonicalError]]), or past its weight budget ([[Cbor.TooLarge]], its limit the budget as applied).
   */
  type Refusal = CanonicalError | Cbor.TooLarge

  /**
   * The weight budget of an encode with none of its caller's ([[Codec.encode]]): `limits.max-proof-weight`, 2^24, the
   * bound every verifier puts on its input, the same in every SDK (canonical-encoding.md section 2). A model can share
   * its parts (a caller's `CanonicalValue` held many times), so a model of a few hundred bytes can stand for a value
   * far heavier, which encoding would build node by node: the budget refuses it first. Encode a heavier model within a
   * budget of its own ([[Codec.encodeWithin]]).
   */
  val DefaultEncodingWeight: Long = xyz.kd5ujc.models.limits.MaxProofWeight.toLong

  /**
   * An encoding: what the run does when it reaches it ([[run]]), one of the run's own instructions ([[Node]]). A
   * container's encoding names its children and the level inside it, and each child's encoding is built only when the
   * run reaches that child, so building an encoding never encodes a child, and a model holding itself takes no host
   * stack per level. Opaque: outside this object an encoding is only built by the codecs' own steps and passed on, so
   * every node it builds is charged, and no caller reads or replaces what the run has charged.
   */
  opaque type Encoded = Node

  /** One entry of a record's map, as [[Encoded]] and as opaque: absent for an absent optional field. */
  opaque type Entry = Field

  /**
   * Where a value is encoded: its nesting level (0 at the root, one more inside each container that fits, [[nested]])
   * and, at the root, the weight budget its run applies ([[run]]): the run holds it, so no level a codec hands down
   * changes it. Opaque, so no caller can start an encoding below the root or nest past the limit unchecked.
   */
  opaque type Level = At

  final private case class At(depth: Int, budget: Long)

  object Level {

    /**
     * The root of an encode within `maxWeight`, as applied: below 0 it is 0, past [[Cbor.MaxEncodedBytes]] that
     * ceiling, as no value is heavier than its encoding is long, so none heavier encodes.
     */
    def root(maxWeight: Long): Level = At(0, applied(maxWeight))

    /** A budget as applied: below 0 it is 0, past [[Cbor.MaxEncodedBytes]] that ceiling. */
    private[Codec] def applied(maxWeight: Long): Long = math.max(0L, math.min(maxWeight, Cbor.MaxEncodedBytes.toLong))

    /** The root of an encode within [[DefaultEncodingWeight]]. */
    val Root: Level = root(DefaultEncodingWeight)

    extension (level: Level) {

      /** The weight budget a run from this level applies: at most [[Cbor.MaxEncodedBytes]]. */
      def budget: Long = level.budget
    }
  }

  /**
   * `encoding` run from `root`, its budget `root`'s as applied (a level Java builds whole is applied as [[Level.root]]
   * applies one), nothing charged yet, a null value charged there (a leaf leaves a null to its container, and the root
   * has none): the value, or the first refusal. The value is checked once more by its weight against the budget the
   * run applied: what the charges already hold for every encoding.
   */
  def run(root: Level)(encoding: Level => Encoded): Either[Refusal, CanonicalValue] =
    encoded(encoding(root), Nil, 0L, 0L, Level.applied(root.budget))

  /** [[run]] from the root of an encode within `maxWeight` ([[Level.root]]). */
  private def rooted(maxWeight: Long)(encoding: Level => Encoded): Either[Refusal, CanonicalValue] =
    run(Level.root(maxWeight))(encoding)

  /**
   * The level inside a container at `level`, if a container fits there: `DepthExceeded` at
   * [[CanonicalValue.MaxDepth]], before the container encodes any child (Rust's `nested`, Go's `Nested`).
   */
  def nested(level: Level): Either[CanonicalError, Level] =
    Either.cond(
      level.depth < CanonicalValue.MaxDepth,
      level.copy(depth = level.depth + 1),
      CanonicalError.DepthExceeded(CanonicalValue.MaxDepth)
    )

  /**
   * The run's instructions, built by the codecs' own steps and read only by the run ([[encoded]]): a value built whole
   * ([[Codec.apply]]), a text, a byte string, a step through another codec, an array, a map or a record yet to open, a
   * refusal; and
   * the run's own, what is left of a container it has opened and a value it has built and charged.
   */
  sealed private trait Node

  private object Node {

    /** A value built whole by its codec ([[Codec.apply]]): charged its weight, a null by its container. */
    final case class Whole(value: CanonicalValue) extends Node

    /** A text, charged by its length before `rule` reads it ([[textWeight]]). */
    final case class Text(text: String, rule: TextRule) extends Node

    /** A byte string, charged by its size before it is copied flat ([[CBytes]]). */
    final case class Bytes(bytes: ByteVector) extends Node

    /** `encoding` of `a` at `level`, built when the run reaches it: a codec mapped or deferred is a step, not a frame. */
    final case class Deferred[A](encoding: (A, Level) => Encoded, a: A, level: Level) extends Node {
      def next: Node = encoding(a, level)
    }

    /** An array of `xs` at `level`, each element encoded by `element`: `min` to `max` of them. */
    final case class Items[A](element: (A, Level) => Encoded, xs: Vector[A], min: Int, max: Option[Int], level: Level) extends Node

    /** A map of text keys at `level`, each value encoded by `value`. */
    final case class Entries[A](value: (A, Level) => Encoded, m: CanonicalEntries[A], level: Level) extends Node

    /** A record at `level`, its fields built at the level inside it once it opens. */
    final case class Record(level: Level, fields: Level => List[Entry]) extends Node

    /** A refusal: the run ends with it. */
    final case class Refused(refusal: Refusal) extends Node

    /** An open array's elements from `next` on, at the level `inner`, after the elements `built`. */
    final case class Elements[A](
      element: (A, Level) => Encoded,
      xs:      Vector[A],
      next:    Int,
      inner:   Level,
      built:   Vector[CanonicalValue]
    ) extends Node

    /** An open map's values still to take, in the order they are taken ([[valueOrder]]), after the entries `built`. */
    final case class Values[A](
      value: (A, Level) => Encoded,
      rest:  LinearSeq[(String, A)],
      inner: Level,
      built: List[(String, CanonicalValue)]
    ) extends Node

    /**
     * An open record's fields still to encode, after the entries `built`: the weight of its own node and its kept keys
     * so far (`own`), and of its null fields, each with its key, which its map drops (`nulls`).
     */
    final case class Fields(rest: List[Entry], built: List[(String, CanonicalValue)], own: Long, nulls: Long) extends Node

    /** A value built and charged, for the container open around it, or the root. */
    final case class Built(value: CanonicalValue) extends Node
  }

  /** A record's entry: absent (an absent optional field, which the map omits), or a key and its value's encoding. */
  sealed private trait Field

  private object Field {
    case object Absent extends Field
    final case class Keyed(key: String, value: Node) extends Field
  }

  /** What a text's codec checks once the text is charged ([[checked]]). */
  sealed private trait TextRule

  private object TextRule {

    /** Its UTF-16. */
    case object Plain extends TextRule

    /** Its UTF-16, then its UTF-8 length, `lo` to `hi`. */
    final case class Sized(lo: Int, hi: Option[Int]) extends TextRule

    /** `pattern`, then its UTF-16. */
    final case class Matching(pattern: TextPattern) extends TextRule

    /** Its UTF-16, its UTF-8 length, then `pattern`. */
    final case class SizedMatching(pattern: TextPattern, lo: Int, hi: Option[Int]) extends TextRule
  }

  /**
   * A container the run has opened, above the child it is encoding: what the container goes on with once that child is
   * built, and the child's key in a map or a record.
   */
  sealed private trait Frame

  private object Frame {

    /** An array whose element `next - 1` is being encoded ([[Node.Elements]]). */
    final case class InArray[A](
      element: (A, Level) => Encoded,
      xs:      Vector[A],
      next:    Int,
      inner:   Level,
      built:   Vector[CanonicalValue]
    ) extends Frame

    /** A map whose value under `key` is being encoded, the values `rest` to take after it ([[Node.Values]]). */
    final case class InMap[A](
      value: (A, Level) => Encoded,
      key:   String,
      rest:  LinearSeq[(String, A)],
      inner: Level,
      built: List[(String, CanonicalValue)]
    ) extends Frame

    /** A record whose field `key` is being encoded, the fields `rest` after it ([[Node.Fields]]). */
    final case class InRecord(key: String, rest: List[Entry], built: List[(String, CanonicalValue)], own: Long, nulls: Long) extends Frame
  }

  /**
   * The run: `node`, with the containers `open` above it (innermost first), `kept` of the value's weight charged against
   * `budget` (as applied) and `dropped` of the weight the maps and records drop charged against the allowance
   * ([[allowance]]). One instruction a step, each child taken only when its container reaches it, so the host's stack
   * holds this loop's one frame at any depth, and nothing past the first refusal is built. The charges are
   * canonical-encoding.md section 2's, in its order:
   *
   *   - a value built whole, its weight; a null none, as its container charges it ([[Codec.apply]]);
   *   - a text, its length, before its content is read ([[textWeight]]);
   *   - a byte string, its size, before it is copied;
   *   - an array: its level ([[nested]]) and its length against the schema, then its own node, its length against the
   *     room left (each element weighs at least 1) and against the ceiling's reach ([[Cbor.arrayFits]]), then each
   *     element in order, a null kept by the array and charged here;
   *   - a map: its level, its own node, its count against the budget and allowance left ([[holds]]), then each value
   *     in the encoded keys' order ([[valueOrder]]) and after it its key: kept, by its length, or dropped with a null
   *     and charged to the allowance;
   *   - a record: its level, then each field in order, and once they are built its own node and kept keys, then its
   *     null fields with their keys, which its map drops, to the allowance;
   *   - the root: a null, and the value's weight once more against the budget.
   */
  @tailrec
  private def encoded(node: Node, open: List[Frame], kept: Long, dropped: Long, budget: Long): Either[Refusal, CanonicalValue] =
    node match {
      case Node.Refused(refusal) => refusal.asLeft

      case Node.Whole(CNull) => encoded(Node.Built(CNull), open, kept, dropped, budget)

      case Node.Whole(v) =>
        val w = v.weight
        if (fits(kept, w, budget)) encoded(Node.Built(v), open, kept + w, dropped, budget) else tooLarge(budget)

      case Node.Text(s, rule) =>
        val w = textWeight(s, budget - kept)
        if (!fits(kept, w, budget)) tooLarge(budget)
        else
          checked(s, rule) match {
            case Right(v) => encoded(Node.Built(v), open, kept + w, dropped, budget)
            case Left(e)  => e.asLeft
          }

      case Node.Bytes(b) =>
        val w = sized(b.size)
        if (fits(kept, w, budget)) encoded(Node.Built(CBytes(b)), open, kept + w, dropped, budget) else tooLarge(budget)

      case step: Node.Deferred[?] => encoded(step.next, open, kept, dropped, budget)

      case Node.Items(element, xs, min, max, level) =>
        nested(level) match {
          case Left(e) => e.asLeft
          case Right(inner) =>
            val n = xs.size
            if (n < min || max.exists(n > _)) mismatch(SchemaReason.ArrayLength(n.toLong, min, max)).asLeft
            else if (!fits(kept, 1L, budget)) tooLarge(budget)
            else if (!fits(kept + 1L, n.toLong, budget)) tooLarge(budget)
            else if (!Cbor.arrayFits(n.toLong)) (Cbor.TooLarge(Cbor.MaxEncodedBytes): Refusal).asLeft
            else encoded(Node.Elements(element, xs, 0, inner, Vector.empty), open, kept + 1L, dropped, budget)
        }

      case Node.Elements(element, xs, next, inner, built) =>
        if (next < xs.size)
          encoded(element(xs(next), inner), Frame.InArray(element, xs, next + 1, inner, built) :: open, kept, dropped, budget)
        else encoded(made(CanonicalValue.array(built)), open, kept, dropped, budget)

      case Node.Entries(value, m, level) =>
        nested(level) match {
          case Left(e) => e.asLeft
          case Right(inner) =>
            if (!fits(kept, 1L, budget) || !holds(m.size, kept + 1L, dropped, budget)) tooLarge(budget)
            else encoded(Node.Values(value, valueOrder(m), inner, Nil), open, kept + 1L, dropped, budget)
        }

      case Node.Values(value, rest, inner, built) =>
        rest.headOption match {
          case Some((k, x)) => encoded(value(x, inner), Frame.InMap(value, k, rest.drop(1), inner, built) :: open, kept, dropped, budget)
          case None         => encoded(made(CanonicalValue.map(built.reverse)), open, kept, dropped, budget)
        }

      case Node.Record(level, fields) =>
        nested(level) match {
          case Left(e)      => e.asLeft
          case Right(inner) => encoded(Node.Fields(fields(inner), Nil, 1L, 0L), open, kept, dropped, budget)
        }

      case Node.Fields(Field.Absent :: rest, built, own, nulls) =>
        encoded(Node.Fields(rest, built, own, nulls), open, kept, dropped, budget)

      case Node.Fields(Field.Keyed(k, v) :: rest, built, own, nulls) =>
        encoded(v, Frame.InRecord(k, rest, built, own, nulls) :: open, kept, dropped, budget)

      case Node.Fields(Nil, built, own, nulls) =>
        if (!fits(kept, own, budget)) tooLarge(budget)
        else if (nulls > 0L && !allows(dropped, nulls, budget)) allowancePassed(budget)
        else encoded(made(CanonicalValue.map(built.reverse)), open, kept + own, dropped + nulls, budget)

      case Node.Built(v) =>
        open match {
          case Nil =>
            if (v == CNull && !fits(kept, 1L, budget)) tooLarge(budget)
            else Either.cond(v.weight <= budget, v, Cbor.TooLarge(budget.toInt))

          case Frame.InArray(element, xs, next, inner, built) :: up =>
            val elements = Node.Elements(element, xs, next, inner, built :+ v)
            if (v != CNull) encoded(elements, up, kept, dropped, budget)
            else if (fits(kept, 1L, budget)) encoded(elements, up, kept + 1L, dropped, budget)
            else tooLarge(budget)

          case Frame.InMap(value, k, rest, inner, built) :: up =>
            val values = Node.Values(value, rest, inner, (k -> v) :: built)
            if (v != CNull) {
              val w = textWeight(k, budget - kept)
              if (fits(kept, w, budget)) encoded(values, up, kept + w, dropped, budget) else tooLarge(budget)
            } else {
              val w = Weight.add(textWeight(k, allowance(budget) - dropped - 1L), 1L)
              if (allows(dropped, w, budget)) encoded(values, up, kept, dropped + w, budget) else allowancePassed(budget)
            }

          case Frame.InRecord(k, rest, built, own, nulls) :: up =>
            val key = sized(Utf16.chargedLength(k))
            val entries = (k -> v) :: built
            val fields =
              if (v != CNull) Node.Fields(rest, entries, Weight.add(own, key), nulls)
              else Node.Fields(rest, entries, own, Weight.add(nulls, Weight.add(key, 1L)))
            encoded(fields, up, kept, dropped, budget)
        }
    }

  /**
   * The order a map's values are taken in, each value's key charged after it: the canonical order of the encoded keys
   * (the shorter UTF-8 first, then code-point order: `canonical-encoding.md` section 2), from [[EncodedOrder]], each
   * key measured once as the heap is built and each entry put in order only when it is reached.
   */
  private def valueOrder[A](m: CanonicalEntries[A]): LinearSeq[(String, A)] = EncodedOrder.of(m.iterator)

  /**
   * Whether a map of `n` entries fits once its own node is charged (`kept` included): each entry weighs at least 2, a
   * kept one against the budget (its value and its key) and a dropped one against the allowance (its key and its null),
   * so a map of more than ⌊b/2⌋ + ⌊a/2⌋ entries, for the budget b and the allowance a left, is refused as the budget's
   * `TooLarge`, in O(1), before any key is read (`canonical-encoding.md` section 2). No map within that count is.
   */
  private def holds(n: Int, kept: Long, dropped: Long, budget: Long): Boolean =
    n.toLong <= (budget - kept) / 2L + (allowance(budget) - dropped) / 2L

  /** The refusal past `budget`, its limit the budget as applied. */
  private def tooLarge(budget: Long): Either[Refusal, CanonicalValue] = (Cbor.TooLarge(budget.toInt): Refusal).asLeft

  /**
   * What the maps and records may drop (their null members, each with its key): [[DefaultEncodingWeight]] or the
   * budget, whichever is larger.
   */
  private def allowance(budget: Long): Long = math.max(budget, DefaultEncodingWeight)

  /** The refusal past the allowance, as `TooLarge` with the allowance as its limit. */
  private def allowancePassed(budget: Long): Either[Refusal, CanonicalValue] = (Cbor.TooLarge(allowance(budget).toInt): Refusal).asLeft

  /** Whether `w` more of the value's weight fit `budget` after `kept`, charging nothing. */
  private def fits(kept: Long, w: Long, budget: Long): Boolean = w <= budget && kept <= budget - w

  /** Whether `w` more of the weight the maps and records drop fit the allowance after `dropped`. */
  private def allows(dropped: Long, w: Long, budget: Long): Boolean = {
    val most = allowance(budget)
    w <= most && dropped <= most - w
  }

  /** A container's value as it is built: the value, or its refusal. */
  private def made(value: Either[CanonicalError, CanonicalValue]): Node = value.fold(Node.Refused(_), Node.Built(_))

  /** A codec's misuse, refused as its encoding ([[Codec.encodeAt]]). */
  private def misuseRefused(m: CodecMisuse): Encoded = Node.Refused(mismatch(SchemaReason.Misuse(m)))

  /** `encoding` of `a` at `level` as a step of the run ([[Codec.deferred]]). */
  private def stepped[A](encoding: (A, Level) => Encoded, a: A, level: Level): Encoded = Node.Deferred(encoding, a, level)

  /** A text's or byte string's weight: one node and its length in bytes. */
  private def sized(n: Long): Long = Weight.add(1L, n)

  /**
   * A text's weight (one node and its length as charged, [[Utf16.chargedLength]]), measured only when its UTF-16
   * length, which is no more than that length, fits `left`: past it, the weight of that length, which is refused as the
   * measured one would be, so a text past the budget is never scanned here. A map key has been scanned once already, as
   * its map took the encoded keys' order ([[EncodedOrder]]), before the first value.
   */
  private def textWeight(s: String, left: Long): Long = {
    val lower = sized(s.length.toLong)
    if (lower > left) lower else sized(Utf16.chargedLength(s))
  }

  /** `s`, charged already, as a text by `rule` ([[TextRule]]). */
  private def checked(s: String, rule: TextRule): Either[CanonicalError, CanonicalValue] =
    rule match {
      case TextRule.Plain                          => CanonicalValue.text(s)
      case TextRule.Sized(lo, hi)                  => sizedChecked(s, lo, hi)
      case TextRule.Matching(pattern)              => matched(s, pattern)
      case TextRule.SizedMatching(pattern, lo, hi) => sizedChecked(s, lo, hi).flatMap(_ => matched(s, pattern))
    }

  private[canonical] def mismatch(reason: SchemaReason): CanonicalError = CanonicalError.TypeMismatch(reason)

  /**
   * A codec misused as `how`, from how it was built: it refuses every value, both ways, before reading it. A codec built
   * from a misused part ([[vector]], [[textMap]], [[sizedMatching]], [[Codec.imap]], [[CanonicalDecoder.family]], a
   * [[defer]]red reference, a decoder's [[choice]] of a misused alternative, found when the codec is first used) is
   * misused as it is, so no empty array or map hides it; a record's field ([[optionalField]],
   * [[CanonicalDecoder.Fields]]) is no part of the record's codec: its misuse is refused as the field is encoded or
   * decoded, before the field is looked up (a generated record's companion builds each field's codec once, on first use,
   * so its misuse is found once).
   */
  def misused[A](how: CodecMisuse): Codec[A] =
    Codec(_ => mismatch(SchemaReason.Misuse(how)).asLeft, CanonicalDecoder.misused(how))

  /** The codec of size bounds other than [[CanonicalDecoder.sizeBounds]]'s. */
  private def boundsMisuse[A]: Codec[A] = misused(CodecMisuse.SchemaSizeBounds)

  /** Any canonical value, unchanged (CDDL `any`). */
  val any: Codec[CanonicalValue] = Codec(_.asRight, (v: CanonicalValue) => v.asRight)

  /**
   * A codec referenced by name and resolved on first use: recursive rules (an expression containing expressions)
   * would otherwise initialise in a cycle.
   */
  def defer[A](codec: => Codec[A]): Codec[A] = {
    lazy val c = codec
    leveled(
      (a, level) => c.deferred(a, level),
      CanonicalDecoder.carrying(List(c.decoder))(v => c.decoder.decodeUnchecked(v))
    )
  }

  val bool: Codec[Boolean] = Codec(b => CBool(b).asRight, CanonicalDecoder.bool)

  /** A byte string of any size, charged by its size before it is copied. */
  val bytes: Codec[ByteVector] = leveled((b, _) => Node.Bytes(b), CanonicalDecoder.bytes)

  /** A text's codec of `rule`, charged by its length before `rule` reads it ([[TextRule]]). */
  private def textBy(rule: TextRule, decoder: CanonicalDecoder[String]): Codec[String] =
    leveled((s, _) => Node.Text(s, rule), decoder)

  /** Text of any length, charged by its length before its UTF-16 is checked. */
  val text: Codec[String] = textBy(TextRule.Plain, CanonicalDecoder.text)

  def intRange(lo: Option[BigInt], hi: Option[BigInt]): Codec[BigInt] =
    Codec(
      i =>
        Either
          .cond(
            lo.forall(i >= _) && hi.forall(i <= _),
            i,
            mismatch(SchemaReason.IntegerRange(i.signum < 0, MagnitudeBits.of(i), lo.map(IntegerBound.of), hi.map(IntegerBound.of)))
          )
          .flatMap(CanonicalValue.int),
      CanonicalDecoder.intRange(lo, hi)
    )

  /**
   * CDDL integers follow RFC 8610: `uint` is major type 0 (0..2^64-1), `nint` major type 1 (-2^64..-1), and `int`
   * either. A wider integer must be an explicit range in the schema.
   */
  val UintMax: BigInt = (BigInt(1) << 64) - 1
  val NintMin: BigInt = -(BigInt(1) << 64)

  val uint: Codec[BigInt] = intRange(Some(BigInt(0)), Some(UintMax))
  val nint: Codec[BigInt] = intRange(Some(NintMin), Some(BigInt(-1)))
  val int: Codec[BigInt] = intRange(Some(NintMin), Some(UintMax))

  def intIn(lo: Int, hi: Int): Codec[Int] =
    Codec(
      i =>
        Either
          .cond(
            i >= lo && i <= hi,
            CInt(i),
            mismatch(SchemaReason.IntegerRange(i < 0, MagnitudeBits.of(i.toLong), Some(IntegerBound.of(lo)), Some(IntegerBound.of(hi))))
          ),
      CanonicalDecoder.intIn(lo, hi)
    )

  def longIn(lo: Long, hi: Long): Codec[Long] =
    Codec(
      i =>
        Either
          .cond(
            i >= lo && i <= hi,
            CInt(i),
            mismatch(SchemaReason.IntegerRange(i < 0, MagnitudeBits.of(i), Some(IntegerBound.of(lo)), Some(IntegerBound.of(hi))))
          ),
      CanonicalDecoder.longIn(lo, hi)
    )

  /** A byte string `lo` to `hi` bytes long: its size checked, then charged, before it is copied. */
  def sizedBytes(lo: Long, hi: Option[Long]): Codec[ByteVector] =
    if (!CanonicalDecoder.sizeBounds(lo, hi)) boundsMisuse
    else
      leveled(
        (b, _) =>
          if (b.size >= lo && hi.forall(b.size <= _)) Node.Bytes(b)
          else Node.Refused(mismatch(SchemaReason.ByteLength(b.size, lo.toInt, hi.map(_.toInt)))),
        CanonicalDecoder.sizedBytes(lo, hi)
      )

  /**
   * Text whose UTF-8 encoding is `lo` to `hi` bytes long (RFC 8610 `.size` on a text string counts bytes): charged by
   * its length, then its UTF-16 checked, then its size.
   */
  def sizedText(lo: Int, hi: Option[Int]): Codec[String] =
    if (!CanonicalDecoder.sizeBounds(lo.toLong, hi.map(_.toLong))) boundsMisuse
    else textBy(TextRule.Sized(lo, hi), CanonicalDecoder.sizedText(lo, hi))

  /** `s` as a text, its UTF-16 checked, then its UTF-8 length against `lo` and `hi`. */
  private def sizedChecked(s: String, lo: Int, hi: Option[Int]): Either[CanonicalError, CanonicalValue] =
    CanonicalValue.text(s).flatMap { t =>
      val n = Utf16.utf8Length(s)
      Either.cond(n >= lo && hi.forall(n <= _), t, mismatch(SchemaReason.TextLength(n, lo, hi)))
    }

  /** `s`, if it matches `pattern`, as a text. */
  private def matched(s: String, pattern: TextPattern): Either[CanonicalError, CanonicalValue] =
    Either.cond(pattern.matches(s), s, mismatch(SchemaReason.PatternMismatch(pattern, Preview.of(s)))).flatMap(CanonicalValue.text)

  /** Exactly the integer `a`; `A` is its singleton type, so the value is fixed by the type. */
  def literalInt[A <: Int & Singleton](a: A): Codec[A] =
    Codec(
      _ => CInt(a).asRight,
      CanonicalDecoder.int.emap(i => Either.cond(i == BigInt(a), a, DecodeReason.IntegerLiteral(a, i.signum < 0, MagnitudeBits.of(i))))
    )

  /** Exactly the text `a`, as its singleton type, charged by its length before it is built. */
  def literalText[A <: String & Singleton](a: A): Codec[A] = {
    val literal: Node = Node.Text(a, TextRule.Plain)
    leveled(
      (_, _) => literal,
      CanonicalDecoder.text.emap(t => Either.cond(t == a, a, DecodeReason.TextLiteral(Preview.of(a), Preview.of(t))))
    )
  }

  /** Text matching the whole of `pattern` (CDDL `.regexp`), one of the profile's patterns: charged by its length first. */
  def matching(pattern: TextPattern): Codec[String] =
    textBy(
      TextRule.Matching(pattern),
      CanonicalDecoder.text.emap(t => Either.cond(pattern.matches(t), t, DecodeReason.PatternMismatch(pattern, Preview.of(t))))
    )

  /**
   * Text of `lo` to `hi` UTF-8 bytes matching `pattern` (`(text .size (lo..hi)) .regexp "pattern"`): charged once, as
   * the one text it is, by its length; then the size, so a text past it is refused by its length before the pattern
   * reads it.
   */
  def sizedMatching(pattern: TextPattern, lo: Int, hi: Option[Int]): Codec[String] = {
    val sized = sizedText(lo, hi)
    val patterned = matching(pattern)
    sized.misuse.fold(
      textBy(
        TextRule.SizedMatching(pattern, lo, hi),
        (v: CanonicalValue) => sized.decoder.decode(v).flatMap(_ => patterned.decoder.decode(v))
      )
    )(misused)
  }

  /** A preview's length, built once, so [[preview]] never builds it (or walks its misuse) again for each preview. */
  private val previewLength: Codec[Long] = longIn(0L, Preview.MaxDecodedLength)

  /**
   * A preview by its normative fields, `{"head": text, "length": uint}` (conformance.md section 8): decoded only as
   * [[Preview.of]] could have built it ([[Preview.decoded]]), its length at most [[Preview.MaxDecodedLength]].
   */
  val preview: Codec[Preview] =
    leveled(
      (p, level) => record(level)(inner => List(field("head", text, p.head, inner), field("length", previewLength, p.length, inner))),
      CanonicalDecoder.record(Set("head", "length")) { f =>
        for {
          head   <- f.required("head")(using CanonicalDecoder.text)
          length <- f.required("length")(using previewLength.decoder)
          p      <- CanonicalDecoder.lifted(Preview.decoded(head, length).leftMap(r => DecodeFailure(Nil, DecodeReason.InvalidPreview(r))))
        } yield p
      }
    )

  /**
   * A map with arbitrary text keys and values of one type (CDDL `{ * text => T }`). Its keys are the caller's, so it is
   * ordered, never hashed. Its values are encoded, and decoded, in the canonical order of the encoded keys (the shorter
   * UTF-8 first, then code-point order: `canonical-encoding.md` section 2), the order the encoding writes them in and
   * every SDK takes them in, whatever the map's own order: each is taken from [[EncodedOrder]] ([[valueOrder]]) once
   * the one before it is built, so the first refusal is the first in that order and none past it is encoded. Its own
   * node is charged as it opens, then its count ([[holds]]), before any key is read or ordered, then each value, then
   * its key: kept with it (charged by its length), or dropped with a null, charged apart ([[encoded]]).
   */
  def textMap[A](value: Codec[A]): Codec[CanonicalEntries[A]] =
    leveled(
      (m, level) => Node.Entries(value.encoding, m, level),
      CanonicalDecoder.carrying(List(value.decoder)) {
        case CMap(entries) =>
          CanonicalDecoder.entries(entries)((k, v) => value.decoder.decodeUnchecked(v).leftMap(_.atKey(k)))
        case other => CanonicalDecoder.failed(DecodeFailure(Nil, DecodeReason.ExpectedType(Vector(ValueKind.Map), ValueKind.of(other))))
      }
    )

  /**
   * A homogeneous array of `min` to `max` elements: bounds other than [[CanonicalDecoder.sizeBounds]]'s, or a misused
   * element, are its misuse. Its level is checked before its length, as Rust and Go check them; then its own node is
   * charged, and its length against the budget left (each element weighs at least 1), as `TooLarge` with the budget,
   * then against the encoding ceiling's reach (its head and a byte for each element), as `TooLarge` with the ceiling,
   * before any element is encoded; then each element as it is built, a null kept by the array and charged there
   * ([[encoded]]).
   */
  def vector[A](element: Codec[A], min: Int, max: Option[Int]): Codec[Vector[A]] =
    if (!CanonicalDecoder.sizeBounds(min.toLong, max.map(_.toLong))) boundsMisuse
    else leveled((xs, level) => Node.Items(element.encoding, xs, min, max, level), CanonicalDecoder.vector(min, max)(using element.decoder))

  /**
   * One map entry of an encoded record, its value at `level` (the record's [[nested]] level); `None` (an absent optional
   * field) is omitted, never written as null.
   */
  def field[A](key: String, codec: Codec[A], value: A, level: Level): Entry =
    Field.Keyed(key, codec.encodeAt(value, level))

  /** [[field]], if present; a misused codec is refused first, so an absent field never hides it. */
  def optionalField[A](
    key:   String,
    codec: Codec[A],
    value: Option[A],
    level: Level
  ): Entry =
    codec.misuse match {
      case None    => value.fold[Entry](Field.Absent)(field(key, codec, _, level))
      case Some(m) => Field.Keyed(key, misuseRefused(m))
    }

  /**
   * The map of a record at `level`: [[nested]] first, so a record past the depth limit is refused before `fields`
   * encodes any entry, each at the level inside it; then its own node and the keys it keeps are charged, and the null
   * fields it drops with their keys, apart, each key as a text is charged ([[Utf16.chargedLength]], [[encoded]]).
   */
  def record(level: Level)(fields: Level => List[Entry]): Encoded = Node.Record(level, fields)

  /**
   * The decoder of a choice of records and texts: the alternative of a record choice whose key set fits a value, every
   * required key present and no key outside the alternative, or the text alternative a text names. The generator only
   * accepts choices where at most one alternative can fit. A value of a kind the choice has no alternative of is
   * `ExpectedType` with the kinds it has (a map when it has records, a text when it has texts), the same in every SDK.
   * A choice of nothing (`SchemaNames`), or of a misused alternative, is the codec's own fault: its misuse, refused before
   * any value is read, by it and by a decoder built from it ([[CanonicalDecoder.misuse]]), as an empty array of it
   * refuses it. The alternatives are listed on first use, once construction is over (a choice of records that hold it),
   * and the one chosen is read as a step of the decoding's own stack ([[CanonicalDecoder.Decoded]]).
   */
  def choice[A](
    alternatives: => List[(Iterable[String], Iterable[String], CanonicalDecoder[A])],
    texts:        => List[(String, A)] = Nil
  ): CanonicalDecoder[A] = {
    lazy val records = alternatives
    lazy val named = texts
    CanonicalDecoder.carrying(records.map(_._3), Option.when(records.isEmpty && named.isEmpty)(CodecMisuse.SchemaNames))(
      chosen(_, records, named)
    )
  }

  /** The alternative of `value` among `alternatives` and `texts` ([[choice]]), decoded. */
  def selectAlternative[A](
    value:        CanonicalValue,
    alternatives: List[(Iterable[String], Iterable[String], CanonicalDecoder[A])],
    texts:        List[(String, A)] = Nil
  ): Either[DecodeFailure, A] = choice(alternatives, texts).decode(value)

  /** [[choice]]'s step, its misuse refused: the alternative `value` names, read unchecked. */
  private def chosen[A](
    value:        CanonicalValue,
    alternatives: List[(Iterable[String], Iterable[String], CanonicalDecoder[A])],
    texts:        List[(String, A)]
  ): CanonicalDecoder.Decoded[A] = {
    val expected = Vector(ValueKind.Map).filter(_ => alternatives.nonEmpty) ++ Vector(ValueKind.Text).filter(_ => texts.nonEmpty)
    def wrongKind(other: CanonicalValue): CanonicalDecoder.Decoded[A] =
      CanonicalDecoder.failed(DecodeFailure(Nil, DecodeReason.ExpectedType(expected, ValueKind.of(other))))
    CanonicalDecoder.keysOf(value) match {
      case Some(_) if alternatives.isEmpty => wrongKind(value)
      case None =>
        value match {
          case CText(t) if texts.nonEmpty =>
            CanonicalDecoder.lifted(
              texts.collectFirst { case (`t`, a) => a }.toRight(DecodeFailure(Nil, DecodeReason.UnknownTextAlternative(Preview.of(t))))
            )
          case other => wrongKind(other)
        }
      case Some(keys) =>
        // the schema's names are looked up in the value's keys, and the value's keys in the alternative's names (a key
        // set in the same order, where a name listed twice counts once): no caller key is hashed
        alternatives.collectFirst {
          case (required, all, d) if required.forall(k => keys.contains(k)) && keys.iterator.forall(CanonicalKeys.within(keys, all)) => d
        }
          .fold(CanonicalDecoder.failed[A](DecodeFailure(Nil, DecodeReason.NoMapAlternative(keys.size))))(_.decodeUnchecked(value))
    }
  }
}
