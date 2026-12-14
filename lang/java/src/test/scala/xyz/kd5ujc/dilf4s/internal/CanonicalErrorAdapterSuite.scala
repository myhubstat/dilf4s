package xyz.kd5ujc.dilf4s.internal

import java.util.{Optional, OptionalInt}

import scala.jdk.CollectionConverters._

import xyz.kd5ujc.core.canonical._
import xyz.kd5ujc.dilf4s.error.{
  CanonicalError => JCanonical,
  DecodeReason => JDecodeReason,
  PathSegment => JPathSegment,
  Preview => JPreview,
  ProfilePattern => JProfilePattern,
  SchemaReason => JReason
}
import xyz.kd5ujc.models.codec_errors.CodecMisuse

import weaver.FunSuite

/** The reference's schema refusals reach Java typed, case for case: no reason is rendered at the binding's boundary. */
object CanonicalErrorAdapterSuite extends FunSuite {

  private def exact(n: BigInt): Optional[JReason.IntegerBound] = Optional.of(new JReason.IntegerBound.Exact(n.bigInteger))

  test("every schema reason maps to its Java record, sizes, bounds and previews typed") {
    val cases: Vector[(SchemaReason, JReason)] = Vector(
      SchemaReason.IntegerRange(false, 4, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(12)))) ->
      new JReason.IntegerRange(false, 4, exact(0), exact(12)),
      SchemaReason.IntegerRange(true, 1, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(12)))) ->
      new JReason.IntegerRange(true, 1, exact(0), exact(12)),
      SchemaReason.IntegerRange(false, 65, Some(IntegerBound.of(BigInt(0))), None) ->
      new JReason.IntegerRange(false, 65, exact(0), Optional.empty[JReason.IntegerBound]()),
      SchemaReason.IntegerRange(false, 0, Some(IntegerBound.of(BigInt(1))), Some(IntegerBound.of(-(BigInt(1) << 1000)))) ->
      new JReason.IntegerRange(false, 0, exact(1), Optional.of(new JReason.IntegerBound.Wide(true, 1001))),
      SchemaReason.IntegerRange(false, 65, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of((BigInt(1) << 64) - 1))) ->
      new JReason.IntegerRange(false, 65, exact(0), exact((BigInt(1) << 64) - 1)),
      SchemaReason.ByteLength(0, 1, Some(8))            -> new JReason.ByteLength(0, 1, OptionalInt.of(8)),
      SchemaReason.TextLength(7, 2, Some(4))            -> new JReason.TextLength(7, 2, OptionalInt.of(4)),
      SchemaReason.TextLength(7, 2, None)               -> new JReason.TextLength(7, 2, OptionalInt.empty()),
      SchemaReason.ArrayLength(0, 1, None)              -> new JReason.ArrayLength(0, 1, OptionalInt.empty()),
      SchemaReason.ArrayLength(9, 1, Some(4))           -> new JReason.ArrayLength(9, 1, OptionalInt.of(4)),
      SchemaReason.ScaleBound(-1, 10000)                -> new JReason.ScaleBound(-1, 10000),
      SchemaReason.Misuse(CodecMisuse.SchemaSizeBounds) -> new JReason.Misuse(JDecodeReason.CodecMisuse.SCHEMA_SIZE_BOUNDS),
      SchemaReason.PatternMismatch(TextPattern.Hex, Preview.of("Z")) -> new JReason.PatternMismatch(
        JProfilePattern.HEX,
        new JPreview("Z", 1, false)
      ),
      SchemaReason.PatternMismatch(TextPattern.Hex0x, Preview.of("Z")) -> new JReason.PatternMismatch(
        JProfilePattern.HEX0X,
        new JPreview("Z", 1, false)
      ),
      SchemaReason.PatternMismatch(TextPattern.Decimal, Preview.of("Z")) -> new JReason.PatternMismatch(
        JProfilePattern.DECIMAL,
        new JPreview("Z", 1, false)
      ),
      SchemaReason.PatternMismatch(TextPattern.StateKey, Preview.of("Z")) -> new JReason.PatternMismatch(
        JProfilePattern.STATE_KEY,
        new JPreview("Z", 1, false)
      ),
      SchemaReason.JsonDecoderRefusal(
        JsonDecoderReason.WrongType(Preview.of("Int"), JsonKind.String),
        Some(JsonDecoderPath.of(Vector(JsonPathSegment.Key(Preview.of("n")), JsonPathSegment.Index(2))))
      ) -> new JReason.JsonDecoderRefusal(
        new JReason.JsonDecoderReason.WrongType(new JPreview("Int", 3, false), JReason.JsonKind.STRING),
        new JReason.JsonDecoderPath.Path(
          java.util.List.of(new JPathSegment.Key(new JPreview("n", 1, false)), new JPathSegment.Index(2)),
          2
        )
      ),
      SchemaReason.JsonDecoderRefusal(JsonDecoderReason.MissingField, Some(JsonDecoderPath.of(Vector.empty))) ->
      new JReason.JsonDecoderRefusal(
        new JReason.JsonDecoderReason.MissingField(),
        new JReason.JsonDecoderPath.Path(java.util.List.of(), 0)
      ),
      SchemaReason.JsonDecoderRefusal(JsonDecoderReason.Custom(Preview.of("no")), None) ->
      new JReason.JsonDecoderRefusal(
        new JReason.JsonDecoderReason.Custom(new JPreview("no", 2, false)),
        new JReason.JsonDecoderPath.Unnamed()
      )
    )
    cases.foldLeft(expect.same(19, cases.size)) {
      case (acc, (reason, java)) =>
        acc.and(
          expect.same(
            new JCanonical.TypeMismatch(java),
            Errors.canonicalError(CanonicalError.TypeMismatch(reason))
          )
        )
    }
  }

  test("a decoder path keeps its first 16 segments and the whole depth") {
    val path = JsonDecoderPath.of((0 until 20).map(i => JsonPathSegment.Index(i.toLong)))
    expect.same(
      new JReason.JsonDecoderPath.Path((0 until 16).map(i => new JPathSegment.Index(i.toLong): JPathSegment).asJava, 20),
      Errors.jsonDecoderPath(Some(path))
    )
  }

  test("every JSON kind maps to its Java constant") {
    expect.same(
      Vector(
        JReason.JsonKind.NULL,
        JReason.JsonKind.BOOLEAN,
        JReason.JsonKind.NUMBER,
        JReason.JsonKind.STRING,
        JReason.JsonKind.ARRAY,
        JReason.JsonKind.OBJECT
      ),
      JsonKind.values.toVector.map(Errors.jsonKind)
    )
  }
}
