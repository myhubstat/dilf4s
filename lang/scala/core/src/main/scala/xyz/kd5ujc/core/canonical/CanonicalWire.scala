package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.models.{codec_errors => wire}

/**
 * How the reference's native codec errors project onto their generated wire views (`shared/schemas/codec-errors.cddl`,
 * conformance.md section 6): what a vector pins and what the family codecs write. Each projection is one exhaustive
 * match over the native cases, so a case added to a native type does not compile until it projects. Bring them into
 * scope with `import CanonicalWire.given`.
 */
object CanonicalWire {

  private def project[N, W](native: N)(using p: WireProjection[N, W]): W = p.wire(native)

  given valueKind: WireProjection[ValueKind, wire.ValueKind] = {
    case ValueKind.Null     => wire.ValueKind.Null
    case ValueKind.Bool     => wire.ValueKind.Bool
    case ValueKind.Int      => wire.ValueKind.Int
    case ValueKind.Rational => wire.ValueKind.Rational
    case ValueKind.Text     => wire.ValueKind.Text
    case ValueKind.Bytes    => wire.ValueKind.Bytes
    case ValueKind.Array    => wire.ValueKind.Array
    case ValueKind.Map      => wire.ValueKind.Map
  }

  given integerBound: WireProjection[IntegerBound, wire.IntegerBound] = {
    case e: IntegerBound.Exact          => wire.IntegerBound.Exact(e.value)
    case IntegerBound.Wide(negative, b) => wire.IntegerBound.Wide(negative, b.toLong)
  }

  given textPattern: WireProjection[TextPattern, wire.ProfilePattern] = {
    case TextPattern.Hex      => wire.ProfilePattern.Hex
    case TextPattern.Hex0x    => wire.ProfilePattern.Hex0x
    case TextPattern.Decimal  => wire.ProfilePattern.Decimal
    case TextPattern.StateKey => wire.ProfilePattern.StateKey
  }

  given jsonKind: WireProjection[JsonKind, wire.JsonKind] = {
    case JsonKind.Null    => wire.JsonKind.Null
    case JsonKind.Boolean => wire.JsonKind.Boolean
    case JsonKind.Number  => wire.JsonKind.Number
    case JsonKind.String  => wire.JsonKind.Text
    case JsonKind.Array   => wire.JsonKind.Array
    case JsonKind.Object  => wire.JsonKind.Object
  }

  given jsonDecoderReason: WireProjection[JsonDecoderReason, wire.JsonDecoderReason] = {
    case JsonDecoderReason.WrongType(expected, actual) => wire.JsonDecoderReason.WrongType(expected, project(actual))
    case JsonDecoderReason.MissingField                => wire.JsonDecoderReason.MissingField
    case JsonDecoderReason.Custom(reason)              => wire.JsonDecoderReason.Custom(reason)
  }

  given jsonPathSegment: WireProjection[JsonPathSegment, wire.PathSegment] = {
    case JsonPathSegment.Key(name)    => wire.PathSegment.Key(name)
    case JsonPathSegment.Index(index) => wire.PathSegment.Index(index)
  }

  /** A JSON decoder's path: `None` when the decoder named no path from the root. */
  given jsonDecoderPath: WireProjection[Option[JsonDecoderPath], wire.JsonDecoderPath] = {
    case None    => wire.JsonDecoderPath.Unnamed
    case Some(p) => wire.JsonDecoderPath.Path(p.segments.map(project(_)), p.depth.toLong)
  }

  given schemaReason: WireProjection[SchemaReason, wire.SchemaReason] = {
    case SchemaReason.ScaleBound(actual, maximum) => wire.SchemaReason.ScaleBound(actual, maximum)
    case SchemaReason.JsonDecoderRefusal(r, path) => wire.SchemaReason.JsonDecoderRefusal(project(r), project(path))
    case SchemaReason.IntegerRange(neg, bits, lo, hi) =>
      wire.SchemaReason.IntegerRange(neg, bits.toLong, lo.map(project(_)), hi.map(project(_)))
    case SchemaReason.ByteLength(actual, lo, hi)       => wire.SchemaReason.ByteLength(actual, lo, hi)
    case SchemaReason.TextLength(actual, lo, hi)       => wire.SchemaReason.TextLength(actual, lo, hi)
    case SchemaReason.ArrayLength(actual, lo, hi)      => wire.SchemaReason.ArrayLength(actual, lo, hi)
    case SchemaReason.PatternMismatch(pattern, actual) => wire.SchemaReason.PatternMismatch(project(pattern), actual)
    case SchemaReason.Misuse(misuse)                   => wire.SchemaReason.Misuse(misuse)
  }

  given canonicalError: WireProjection[CanonicalError, wire.CanonicalError] = {
    case CanonicalError.UnpairedSurrogate                    => wire.CanonicalError.UnpairedSurrogate
    case CanonicalError.DuplicateKey(key)                    => wire.CanonicalError.DuplicateKey(key)
    case CanonicalError.RationalTooWide(limit)               => wire.CanonicalError.RationalTooWide(limit)
    case CanonicalError.IntegerTooWide(limit)                => wire.CanonicalError.IntegerTooWide(limit)
    case CanonicalError.JsonSyntax(offset, reason)           => wire.CanonicalError.JsonSyntax(offset, reason)
    case CanonicalError.InvalidNumber(length, offset, bound) => wire.CanonicalError.InvalidNumber(length, offset, bound)
    case CanonicalError.NotJsonRepresentable(what)           => wire.CanonicalError.NotJsonRepresentable(what)
    case CanonicalError.TypeMismatch(reason)                 => wire.CanonicalError.TypeMismatch(project(reason))
    case CanonicalError.UnexpectedEnd(offset)                => wire.CanonicalError.UnexpectedEnd(offset)
    case CanonicalError.TrailingBytes(offset)                => wire.CanonicalError.TrailingBytes(offset)
    case CanonicalError.DepthExceeded(limit)                 => wire.CanonicalError.DepthExceeded(limit)
    case CanonicalError.NonCanonical(offset, reason)         => wire.CanonicalError.NonCanonical(offset, reason)
    case CanonicalError.Unsupported(offset, item)            => wire.CanonicalError.Unsupported(offset, item)
    case CanonicalError.InvalidUtf8(offset)                  => wire.CanonicalError.InvalidUtf8(offset)
  }

  given decodeReason: WireProjection[DecodeReason, wire.DecodeReason] = {
    case DecodeReason.ExpectedType(expected, actual) => wire.DecodeReason.ExpectedType(expected.map(project(_)), project(actual))
    case DecodeReason.IntegerRange(neg, bits, lo, hi) =>
      wire.DecodeReason.IntegerRange(neg, bits.toLong, lo.map(project(_)), hi.map(project(_)))
    case DecodeReason.ByteLength(actual, lo, hi)  => wire.DecodeReason.ByteLength(actual, lo, hi)
    case DecodeReason.TextLength(actual, lo, hi)  => wire.DecodeReason.TextLength(actual, lo, hi)
    case DecodeReason.ArrayLength(actual, lo, hi) => wire.DecodeReason.ArrayLength(actual.toLong, lo, hi)
    case DecodeReason.MissingKey(key)             => wire.DecodeReason.MissingKey(key)
    case DecodeReason.UnknownKeys(count, first)   => wire.DecodeReason.UnknownKeys(count.toLong, first)
    case DecodeReason.IntegerLiteral(expected, neg, bits) =>
      wire.DecodeReason.IntegerLiteral(project(IntegerBound.of(BigInt(expected))), neg, bits.toLong)
    case DecodeReason.TextLiteral(expected, actual)       => wire.DecodeReason.TextLiteral(expected, actual)
    case DecodeReason.PatternMismatch(pattern, actual)    => wire.DecodeReason.PatternMismatch(project(pattern), actual)
    case DecodeReason.UnknownTextAlternative(actual)      => wire.DecodeReason.UnknownTextAlternative(actual)
    case DecodeReason.NoMapAlternative(keys)              => wire.DecodeReason.NoMapAlternative(keys.toLong)
    case DecodeReason.UnknownEnumInteger(name, neg, bits) => wire.DecodeReason.UnknownEnumInteger(name, neg, bits.toLong)
    case DecodeReason.InvalidPreview(refusal)             => wire.DecodeReason.InvalidPreview(refusal)
    case DecodeReason.Canonical(cause)                    => wire.DecodeReason.Canonical(project(cause))
    case DecodeReason.Misuse(misuse)                      => wire.DecodeReason.Misuse(misuse)
  }

  /** A decode failure's wire form: its reason, its path's first [[DecodeFailure.MaxWirePath]] steps, its whole depth. */
  given decodeFailure: WireProjection[DecodeFailure, wire.DecodeRefusal] = f =>
    wire.DecodeRefusal.Decode(project(f.reason), f.path.iterator.take(DecodeFailure.MaxWirePath).toVector, f.path.size.toLong)

  /** Bytes or JSON text that is not canonical, refused before any value is decoded: `decode-refusal`'s `Canonical`. */
  def refusal(cause: CanonicalError): wire.DecodeRefusal = wire.DecodeRefusal.Canonical(project(cause))

  /**
   * A value heavier than `limit` (`ProofInput.MaxProofWeight`), refused from its weight before it is decoded: the
   * reason `OverWeight` at the root, with no path. A native family holds it as its own case, which projects here.
   */
  def overWeight(limit: Long): wire.DecodeRefusal = wire.DecodeRefusal.Decode(wire.DecodeReason.OverWeight(BigInt(limit)), Vector.empty, 0L)

  given tooLarge: WireProjection[Cbor.TooLarge, wire.EncodeError] = t => wire.EncodeError.TooLarge(t.limit)

  given renderError: WireProjection[CanonicalJson.RenderError, wire.RenderError] = {
    case CanonicalJson.RenderError.Canonical(error) => wire.RenderError.Canonical(project(error))
    case CanonicalJson.RenderError.TooLarge(limit)  => wire.RenderError.TooLarge(limit)
  }
}
