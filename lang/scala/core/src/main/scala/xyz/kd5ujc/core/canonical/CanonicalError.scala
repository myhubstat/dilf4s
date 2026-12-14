package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.models.codec_errors.CodecMisuse
import xyz.kd5ujc.numerics.ArithmeticError

export xyz.kd5ujc.models.codec_errors.{
  CanonicalErrorKind,
  JsonSyntaxReason,
  NonCanonicalReason,
  NotJson,
  NumberBound,
  NumberBoundKind,
  UnsupportedItem,
  UnsupportedItemKind
}

sealed trait CanonicalError extends Product with Serializable {

  def kind: CanonicalErrorKind
}

object CanonicalError {
  case object UnpairedSurrogate extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.UnpairedSurrogate
  }

  final case class DuplicateKey(key: xyz.kd5ujc.core.canonical.Preview) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.DuplicateKey
  }

  final case class RationalTooWide(limit: Long) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.RationalTooWide
  }

  final case class IntegerTooWide(limit: Long) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.IntegerTooWide
  }

  final case class JsonSyntax(offset: Long, reason: JsonSyntaxReason) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.JsonSyntax
  }

  final case class InvalidNumber(length: Option[Long], offset: Option[Long], bound: Option[NumberBound]) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.InvalidNumber
  }

  final case class NotJsonRepresentable(what: NotJson) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.NotJsonRepresentable
  }

  final case class TypeMismatch(reason: SchemaReason) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.TypeMismatch
    override def toString: String = s"TypeMismatch(${reason.message})"
  }

  final case class UnexpectedEnd(offset: Long) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.UnexpectedEnd
  }

  final case class TrailingBytes(offset: Long) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.TrailingBytes
  }

  final case class DepthExceeded(limit: Long) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.DepthExceeded
  }

  final case class NonCanonical(offset: Long, reason: NonCanonicalReason) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.NonCanonical
  }

  final case class Unsupported(offset: Long, item: UnsupportedItem) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.Unsupported
  }

  final case class InvalidUtf8(offset: Long) extends CanonicalError {
    def kind: CanonicalErrorKind = CanonicalErrorKind.InvalidUtf8
  }
}

/**
 * Why the reference's typed encoder refused a value outside its schema (`schema-reason` of
 * `shared/schemas/codec-errors.cddl`, onto which it projects): the schema's cases, spelled as [[DecodeReason]] spells
 * them. The schema's host cases (an argument, receiver or value part not of its host type) are the dynamically typed
 * SDKs'; the reference's static types rule them out.
 */
enum SchemaReason {
  case ScaleBound(actual: Int, maximum: Int)

  /**
   * A JSON decoder refused the value, projected to bounded typed details rather than retained: the decoder's own
   * refusal can hold the whole rejected value (conformance.md §8). `path` is `None` when the decoder's cursor history
   * names no path from the root.
   */
  case JsonDecoderRefusal(reason: JsonDecoderReason, path: Option[JsonDecoderPath])

  /** An integer outside the range, by its sign and [[MagnitudeBits]]. */
  case IntegerRange(negative: Boolean, bits: Int, lower: Option[IntegerBound], upper: Option[IntegerBound])
  case ByteLength(actual: Long, lower: Int, upper: Option[Int])
  case TextLength(actual: Long, lower: Int, upper: Option[Int])
  case ArrayLength(actual: Long, lower: Int, upper: Option[Int])
  case PatternMismatch(pattern: TextPattern, actual: Preview)

  /** The codec itself misused, never the value's fault: a size bound below 0, refused before the value is read. */
  case Misuse(misuse: CodecMisuse)

  def message: String = this match {
    case ScaleBound(_, maximum)           => s"the scale bound is not an integer from 0 to $maximum"
    case JsonDecoderRefusal(reason, path) => s"JSON decoder refusal: ${reason.message}${path.fold("")(p => s" at ${p.short}")}"
    case IntegerRange(neg, bits, lo, hi)  => s"${DecodeReason.integer(neg, bits)} outside ${lo.fold("")(_.short)}..${hi.fold("")(_.short)}"
    case ByteLength(actual, _, _)         => s"byte string of $actual bytes outside the schema size"
    case TextLength(actual, _, _)         => s"text of $actual UTF-8 bytes outside the schema size"
    case ArrayLength(actual, _, _)        => s"array of $actual elements outside the schema size"
    case PatternMismatch(pattern, actual) => s"$actual does not match ${pattern.source}"
    case Misuse(misuse)                   => s"the codec misused: ${misuse.wire}"
  }
}

object NumberBounds {

  /** The bound a decimal's arithmetic refusal names, if it names one (a division by zero names none). */
  def of(e: ArithmeticError): Option[NumberBound] = e match {
    case ArithmeticError.DigitsOutOfRange(digits, max) => Some(NumberBound.Digits(digits.toLong, max.toLong))
    case ArithmeticError.ScaleOutOfRange(scale, max)   => Some(NumberBound.Scale(scale, max.toLong))
    case ArithmeticError.DivisionByZero                => None
  }
}
