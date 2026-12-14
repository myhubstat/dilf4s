package xyz.kd5ujc.dilf4s.internal

import java.math.BigInteger

import xyz.kd5ujc.core.canonical.{CanonicalError, DecodeFailure, DecodeReason, IntegerBound, Preview, TextPattern, ValueKind}
import xyz.kd5ujc.dilf4s.error.{
  CanonicalError => JCanonical,
  DecodeFailure => JDecodeFailure,
  DecodeReason => JDecodeReason,
  PathSegment => JPathSegment,
  Preview => JPreview,
  ProfilePattern => JProfilePattern,
  SchemaReason => JSchema
}
import xyz.kd5ujc.models.codec_errors.{CodecMisuse, PathSegment, PreviewRefusal}

import weaver.SimpleIOSuite

/** A decoder's refusal reaches Java as its typed reason and its typed path; only `message()` renders them. */
object DecodeFailureAdapterSuite extends SimpleIOSuite {

  private def preview(s: String): JPreview = new JPreview(s, s.length.toLong, false)
  private def at(reason: JDecodeReason): JDecodeFailure = new JDecodeFailure(java.util.List.of(), reason)
  private def exact(n: Long): java.util.Optional[JSchema.IntegerBound] =
    java.util.Optional.of(new JSchema.IntegerBound.Exact(BigInteger.valueOf(n)))

  pureTest("every decode reason maps to its exact Java mirror and reads as the reference's") {
    val cases: Vector[(DecodeReason, JDecodeReason)] = Vector(
      DecodeReason.ExpectedType(Vector(ValueKind.Int, ValueKind.Text), ValueKind.Map) ->
      new JDecodeReason.ExpectedType(
        java.util.List.of(JDecodeReason.ValueKind.INT, JDecodeReason.ValueKind.TEXT),
        JDecodeReason.ValueKind.MAP
      ),
      DecodeReason.IntegerRange(false, 9, Some(IntegerBound.of(0)), Some(IntegerBound.of(255))) ->
      new JDecodeReason.IntegerRange(false, 9, exact(0L), exact(255L)),
      DecodeReason.IntegerRange(true, 202, Some(IntegerBound.Wide(true, 201)), None) ->
      new JDecodeReason.IntegerRange(
        true,
        202,
        java.util.Optional.of(new JSchema.IntegerBound.Wide(true, 201)),
        java.util.Optional.empty()
      ),
      DecodeReason.IntegerRange(false, 202, None, Some(IntegerBound.of(BigInt(1) << 200))) ->
      new JDecodeReason.IntegerRange(
        false,
        202,
        java.util.Optional.empty(),
        java.util.Optional.of(new JSchema.IntegerBound.Wide(false, 201))
      ),
      DecodeReason.ByteLength(33L, 32, Some(32))                 -> new JDecodeReason.ByteLength(33L, 32, java.util.OptionalInt.of(32)),
      DecodeReason.ByteLength(0L, 1, None)                       -> new JDecodeReason.ByteLength(0L, 1, java.util.OptionalInt.empty()),
      DecodeReason.TextLength(5L, 0, Some(4))                    -> new JDecodeReason.TextLength(5L, 0, java.util.OptionalInt.of(4)),
      DecodeReason.ArrayLength(3, 4, None)                       -> new JDecodeReason.ArrayLength(3, 4, java.util.OptionalInt.empty()),
      DecodeReason.MissingKey(Preview.of("index"))               -> new JDecodeReason.MissingKey(preview("index")),
      DecodeReason.UnknownKeys(1, Preview.of("x"))               -> new JDecodeReason.UnknownKeys(1, preview("x")),
      DecodeReason.UnknownKeys(2, Preview.of("y"))               -> new JDecodeReason.UnknownKeys(2, preview("y")),
      DecodeReason.IntegerLiteral(1, false, 2)                   -> new JDecodeReason.IntegerLiteral(1, false, 2),
      DecodeReason.IntegerLiteral(1, true, 1)                    -> new JDecodeReason.IntegerLiteral(1, true, 1),
      DecodeReason.TextLiteral(Preview.of("a"), Preview.of("b")) -> new JDecodeReason.TextLiteral(preview("a"), preview("b")),
      DecodeReason.PatternMismatch(TextPattern.Hex, Preview.of("xyz")) ->
      new JDecodeReason.PatternMismatch(JProfilePattern.HEX, preview("xyz")),
      DecodeReason.UnknownTextAlternative(Preview.of("nope")) -> new JDecodeReason.UnknownTextAlternative(preview("nope")),
      DecodeReason.NoMapAlternative(3)                        -> new JDecodeReason.NoMapAlternative(3),
      DecodeReason.UnknownEnumInteger(Preview.of("hash-algorithm"), false, 8) ->
      new JDecodeReason.UnknownEnumInteger(preview("hash-algorithm"), false, 8),
      DecodeReason.UnknownEnumInteger(Preview.of("hash-algorithm"), true, 1) ->
      new JDecodeReason.UnknownEnumInteger(preview("hash-algorithm"), true, 1),
      DecodeReason.InvalidPreview(PreviewRefusal.HeadNotFull) -> new JDecodeReason.InvalidPreview(
        JDecodeReason.PreviewRefusal.HEAD_NOT_FULL
      ),
      DecodeReason.Canonical(CanonicalError.DuplicateKey(Preview.of("k"))) ->
      new JDecodeReason.Canonical(new JCanonical.DuplicateKey(preview("k"))),
      DecodeReason.Misuse(CodecMisuse.NoDecoder) -> new JDecodeReason.Misuse(JDecodeReason.CodecMisuse.NO_DECODER)
    )
    val failures = cases.map(c => DecodeFailure(Nil, c._1))
    // Canonical's message renders its cause, whose Java rendering is the Java record's
    val causeFree = failures.filterNot(_.reason.ordinal == 14)
    expect
      .same((0 until 16).toVector, cases.map(_._1.ordinal).distinct.sorted)
      .and(expect.same(cases.map(c => at(c._2)), failures.map(Errors.canonicalDecodeFailure)))
      .and(expect.same(causeFree.map(_.message), causeFree.map(f => Errors.canonicalDecodeFailure(f).message)))
  }

  pureTest("a path keeps its typed keys and indices, outermost first, and renders as the reference's") {
    val long = "k\"\\\n" + "x" * 40
    val failure =
      DecodeFailure(
        List(PathSegment.Key(Preview.of("proof")), PathSegment.Index(3), PathSegment.Key(Preview.of(long))),
        DecodeReason.MissingKey(Preview.of(long))
      )
    val longPreview = new JPreview("k\"\\\n" + "x" * 28, 44L, true)
    expect
      .same(
        new JDecodeFailure(
          java.util.List.of(new JPathSegment.Key(preview("proof")), new JPathSegment.Index(3), new JPathSegment.Key(longPreview)),
          new JDecodeReason.MissingKey(longPreview)
        ),
        Errors.canonicalDecodeFailure(failure)
      )
      .and(expect.same(failure.message, Errors.canonicalDecodeFailure(failure).message))
      .and(expect.same(failure.atKey("outer").message, Errors.canonicalDecodeFailure(failure.atKey("outer")).message))
  }

  pureTest("every value kind, preview refusal and codec misuse mirrors the reference's, by name and in order") {
    val kinds = ValueKind.values.toVector
    val expectedType = Errors.canonicalDecodeFailure(DecodeFailure(Nil, DecodeReason.ExpectedType(kinds, ValueKind.Null))).reason
    val refusals =
      PreviewRefusal.values.toVector.map(r => Errors.canonicalDecodeFailure(DecodeFailure(Nil, DecodeReason.InvalidPreview(r))).reason)
    val misuses = CodecMisuse.values.toVector.map(m => Errors.canonicalDecodeFailure(DecodeFailure(Nil, DecodeReason.Misuse(m))).reason)
    expect
      .same(
        new JDecodeReason.ExpectedType(java.util.List.of(JDecodeReason.ValueKind.values*), JDecodeReason.ValueKind.NULL),
        expectedType
      )
      .and(expect.same(kinds.map(_.label), JDecodeReason.ValueKind.values.toVector.map(_.label)))
      .and(
        expect.same(JDecodeReason.PreviewRefusal.values.toVector.map(r => new JDecodeReason.InvalidPreview(r): JDecodeReason), refusals)
      )
      .and(expect.same(PreviewRefusal.values.toVector.map(_.wire), JDecodeReason.PreviewRefusal.values.toVector.map(_.wire)))
      .and(expect.same(JDecodeReason.CodecMisuse.values.toVector.map(m => new JDecodeReason.Misuse(m): JDecodeReason), misuses))
      .and(expect.same(CodecMisuse.values.toVector.map(_.wire), JDecodeReason.CodecMisuse.values.toVector.map(_.wire)))
  }
}
