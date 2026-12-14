package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.models.codec_errors.{CodecMisuse, PreviewRefusal}

enum ValueKind(val label: String) {
  case Null extends ValueKind("null")
  case Bool extends ValueKind("bool")
  case Int extends ValueKind("int")
  case Rational extends ValueKind("rational")
  case Text extends ValueKind("text")
  case Bytes extends ValueKind("bytes")
  case Array extends ValueKind("array")
  case Map extends ValueKind("map")
}

object ValueKind {
  def of(value: CanonicalValue): ValueKind = value match {
    case CanonicalValue.CNull        => Null
    case CanonicalValue.CBool(_)     => Bool
    case CanonicalValue.CInt(_)      => Int
    case CanonicalValue.CRational(_) => Rational
    case CanonicalValue.CText(_)     => Text
    case CanonicalValue.CBytes(_)    => Bytes
    case CanonicalValue.CArray(_)    => Array
    case CanonicalValue.CMap(_)      => Map
  }
}

enum DecodeReason {
  case ExpectedType(expected: Vector[ValueKind], actual: ValueKind)

  /** An integer outside the range, by its sign and [[MagnitudeBits]]. */
  case IntegerRange(negative: Boolean, bits: Int, lower: Option[IntegerBound], upper: Option[IntegerBound])
  case ByteLength(actual: Long, lower: Int, upper: Option[Int])
  case TextLength(actual: Long, lower: Int, upper: Option[Int])
  case ArrayLength(actual: Int, lower: Int, upper: Option[Int])
  case MissingKey(key: Preview)
  case UnknownKeys(count: Int, first: Preview)

  /** An integer other than the literal, by its sign and [[MagnitudeBits]]. */
  case IntegerLiteral(expected: Int, negative: Boolean, actualBits: Int)
  case TextLiteral(expected: Preview, actual: Preview)
  case PatternMismatch(pattern: TextPattern, actual: Preview)
  case UnknownTextAlternative(actual: Preview)
  case NoMapAlternative(keys: Int)

  /** An integer that is no case of the enumeration, by its sign and [[MagnitudeBits]]. */
  case UnknownEnumInteger(enumName: Preview, negative: Boolean, actualBits: Int)

  /** A decoded `{"head", "length"}` pair that [[Preview.of]] could not have produced (conformance.md section 8). */
  case InvalidPreview(refusal: PreviewRefusal)
  case Canonical(cause: CanonicalError)

  /** The codec itself misused, never an input's fault: a choice of no alternatives, or a size bound below 0. */
  case Misuse(misuse: CodecMisuse)

  def message: String = this match {
    case ExpectedType(expected, actual)  => s"expected ${expected.map(_.label).mkString(" or ")}, got ${actual.label}"
    case IntegerRange(neg, bits, lo, hi) => s"${DecodeReason.integer(neg, bits)} outside ${lo.fold("")(_.short)}..${hi.fold("")(_.short)}"
    case ByteLength(n, lo, hi)           => s"byte string of $n bytes, expected $lo..${hi.fold("")(_.toString)}"
    case TextLength(n, lo, hi)           => s"text of $n UTF-8 bytes, expected $lo..${hi.fold("")(_.toString)}"
    case ArrayLength(n, lo, hi)          => s"array of $n elements, expected $lo..${hi.fold("")(_.toString)}"
    case MissingKey(key)                 => s"missing required key $key"
    case UnknownKeys(count, first)       => s"$count unknown ${if (count == 1) "key" else "keys"}, the first $first"
    case IntegerLiteral(expected, neg, bits) => s"expected $expected, got ${DecodeReason.integer(neg, bits)}"
    case TextLiteral(expected, actual)       => s"expected $expected, got $actual"
    case PatternMismatch(pattern, actual)    => s"$actual does not match ${pattern.source}"
    case UnknownTextAlternative(actual)      => s"$actual is not an alternative"
    case NoMapAlternative(keys)              => s"no alternative fits a map of $keys keys"
    case UnknownEnumInteger(name, neg, bits) => s"${DecodeReason.integer(neg, bits)} is not a ${name.short}"
    case InvalidPreview(refusal)             => s"not a preview: ${refusal.wire}"
    case Canonical(cause)                    => cause.toString
    case Misuse(misuse)                      => s"the codec misused: ${misuse.wire}"
  }
}

object DecodeReason {

  /** A refused integer as a message names it: by its sign and magnitude's bit length, never its digits. */
  def integer(negative: Boolean, bits: Int): String = s"${if (negative) "a negative" else "an"} integer of $bits bits"
}
