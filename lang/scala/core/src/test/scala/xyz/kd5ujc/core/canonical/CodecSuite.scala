package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.test.fixture

import weaver.SimpleIOSuite

object CodecSuite extends SimpleIOSuite {
  private def txt(s: String): CanonicalValue = CanonicalValue.text(s).fixture

  private val two64 = BigInt(1) << 64

  pureTest("CDDL integers follow RFC 8610: uint, nint and int are major types 0, 1 and either") {
    def fits(c: Codec[BigInt], n: BigInt): Boolean = c.encode(n).isRight && c.decoder.decode(CanonicalGens.int(n)).isRight
    expect(fits(Codec.uint, two64 - 1), "2^64 - 1 is a uint")
      .and(expect(!fits(Codec.uint, two64), "2^64 is not a uint"))
      .and(expect(!fits(Codec.uint, -1), "-1 is not a uint"))
      .and(expect(fits(Codec.nint, -two64), "-2^64 is a nint"))
      .and(expect(!fits(Codec.nint, -two64 - 1), "-2^64 - 1 is not a nint"))
      .and(expect(!fits(Codec.nint, 0), "0 is not a nint"))
      .and(expect(fits(Codec.int, -two64) && fits(Codec.int, two64 - 1), "int spans both major types"))
      .and(expect(!fits(Codec.int, two64) && !fits(Codec.int, -two64 - 1), "and no further"))
      .and(
        expect.same(
          Left(
            CanonicalError
              .TypeMismatch(SchemaReason.IntegerRange(false, 65, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(two64 - 1))))
          ),
          Codec.uint.encode(two64)
        )
      )
  }

  pureTest("a name the schema lists twice counts once: it cannot make room for an unknown key") {
    val m = CanonicalValue
      .map(List("a" -> CanonicalValue.CInt(1), "unexpected" -> CanonicalValue.CInt(2)))
      .fixture
    val record = CanonicalDecoder.record(List("a", "a"))(f => f.required[BigInt]("a")).decode(m)
    val chosen = Codec.selectAlternative(
      m,
      List((List("a"), List("a", "a"), CanonicalDecoder.record(List("a", "a"))(_ => CanonicalDecoder.decoded(1))))
    )
    val fits = CanonicalValue.map(List("a" -> CanonicalValue.CInt(1))).fixture
    expect
      .same(Left(DecodeFailure(Nil, DecodeReason.UnknownKeys(1, Preview.of("unexpected")))), record)
      .and(expect.same(Left(DecodeFailure(Nil, DecodeReason.NoMapAlternative(2))), chosen))
      .and(expect.same(Right(BigInt(1)), CanonicalDecoder.record(List("a", "a"))(f => f.required[BigInt]("a")).decode(fits)))
      .and(
        expect.same(
          Right(1),
          Codec.selectAlternative(
            fits,
            List((List("a"), List("a", "a"), CanonicalDecoder.record(List("a", "a"))(_ => CanonicalDecoder.decoded(1))))
          )
        )
      )
  }

  pureTest("a refused integer is named by its size, never its digits") {
    val huge = BigInt(1) << 1000000
    val widest = CanonicalGens.int((BigInt(1) << CanonicalValue.MaxIntegerBits) - 1)
    expect
      .same(
        Left(
          DecodeFailure(Nil, DecodeReason.IntegerRange(false, 33219, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(two64 - 1))))
        ),
        Codec.uint.decoder.decode(widest)
      )
      .and(
        expect.same(
          Left(
            CanonicalError
              .TypeMismatch(SchemaReason.IntegerRange(false, 1000001, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(two64 - 1))))
          ),
          Codec.uint.encode(huge)
        )
      )
  }

  pureTest("a refused literal is named by the size of what came instead") {
    expect.same(
      Left(DecodeFailure(Nil, DecodeReason.IntegerLiteral(7, false, 33219))),
      Codec.literalInt(7).decoder.decode(CanonicalGens.int((BigInt(1) << CanonicalValue.MaxIntegerBits) - 1))
    )
  }

  pureTest("a sized text string is measured in UTF-8 bytes (RFC 8610 .size), not UTF-16 units") {
    val codec = Codec.sizedText(2, Some(4))
    // "é" is 1 UTF-16 unit and 2 UTF-8 bytes; "😀" is 2 units and 4 bytes; "éé€" is 3 units and 7 bytes
    expect(codec.decoder.decode(txt("é")).isRight, "2 bytes fits 2..4")
      .and(expect(codec.decoder.decode(txt("😀")).isRight, "4 bytes fits 2..4"))
      .and(expect.same(Left(DecodeFailure(Nil, DecodeReason.TextLength(7, 2, Some(4)))), codec.decoder.decode(txt("éé€"))))
      .and(expect.same(Left(DecodeFailure(Nil, DecodeReason.TextLength(1, 2, Some(4)))), codec.decoder.decode(txt("a"))))
      .and(expect.same(Left(CanonicalError.TypeMismatch(SchemaReason.TextLength(7, 2, Some(4)))), codec.encode("éé€")))
      .and(expect.same(Right(txt("é")), codec.encode("é")))
  }

  pureTest("a sized pattern checks its size before its pattern, decoding and encoding alike") {
    val codec = Codec.sizedMatching(TextPattern.Hex, 0, Some(4))
    expect
      .same(Left(DecodeFailure(Nil, DecodeReason.TextLength(6, 0, Some(4)))), codec.decoder.decode(txt("zzzzzz")))
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.PatternMismatch(TextPattern.Hex, Preview.of("abc")))),
          codec.decoder.decode(txt("abc"))
        )
      )
      .and(expect.same(Right("abcd"), codec.decoder.decode(txt("abcd"))))
      .and(expect.same(Right(txt("abcd")), codec.encode("abcd")))
      .and(expect.same(Left(CanonicalError.TypeMismatch(SchemaReason.TextLength(6, 0, Some(4)))), codec.encode("zzzzzz")))
      .and(
        expect
          .same(Left(CanonicalError.TypeMismatch(SchemaReason.PatternMismatch(TextPattern.Hex, Preview.of("abc")))), codec.encode("abc"))
      )
  }
}
