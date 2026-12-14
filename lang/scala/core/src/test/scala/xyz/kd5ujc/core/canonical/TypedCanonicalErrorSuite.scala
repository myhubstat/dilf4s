package xyz.kd5ujc.core.canonical

import scala.compiletime.testing.{ErrorKind, typeCheckErrors}
import scala.compiletime.{erasedValue, summonFrom}
import scala.deriving.Mirror

import xyz.kd5ujc.test.fixture

import scodec.bits.ByteVector
import weaver.FunSuite

object TypedCanonicalErrorSuite extends FunSuite {

  // a BigInteger subclass carrying a payload beside its value: an integer bound must not keep it reachable
  private final class Heavy extends java.math.BigInteger("18446744073709551616") {
    val payload: Array[Byte] = new Array[Byte](1 << 20)
  }

  // an Iterable whose own take hands back everything: a path must keep its bound regardless
  private final class Greedy(n: Int) extends Iterable[JsonPathSegment] {
    def iterator: Iterator[JsonPathSegment] = Iterator.tabulate(n)(i => JsonPathSegment.Index(i.toLong))
    override def take(k: Int): Iterable[JsonPathSegment] = this
  }
  private inline def typedField[T]: Boolean = inline erasedValue[T] match {
    case _: String                                  => false
    case _: Boolean | _: Int | _: Long | _: Preview => true
    // an exact bound holds a BigInt of at most MaxExactBits bits: IntegerBound.of is its only constructor
    case _: IntegerBound.Exact            => true
    case _: IntegerBound.Wide             => typedProduct[IntegerBound.Wide]
    case _: IntegerBound                  => typedField[IntegerBound.Exact] && typedField[IntegerBound.Wide]
    case _: JsonDecoderPath               => typedField[Vector[JsonPathSegment]]
    case _: CanonicalError | _: ValueKind => true
    case _: SchemaReason | _: JsonSyntaxReason | _: NonCanonicalReason | _: NotJson | _: NumberBound | _: UnsupportedItem => true
    case _: Option[t]                                                                                                     => typedField[t]
    case _: List[t]                                                                                                       => typedField[t]
    case _: Vector[t]                                                                                                     => typedField[t]
    case _ =>
      summonFrom {
        case m: Mirror.ProductOf[T] => typedFields[m.MirroredElemTypes]
        case m: Mirror.SumOf[T]     => typedCases[m.MirroredElemTypes]
        case _                      => false
      }
  }

  private inline def typedFields[T <: Tuple]: Boolean = inline erasedValue[T] match {
    case _: EmptyTuple => true
    case _: (h *: t)   => typedField[h] && typedFields[t]
  }

  private inline def typedProduct[T]: Boolean = inline erasedValue[T] match {
    // a CBOR tag number, the one BigInt field: CBOR encodes it in at most 64 bits
    case _: xyz.kd5ujc.models.codec_errors.UnsupportedItem.Tag => true
    case _ =>
      summonFrom {
        case m: Mirror.ProductOf[T] => typedFields[m.MirroredElemTypes]
      }
  }

  private inline def typedCases[T <: Tuple]: Boolean = inline erasedValue[T] match {
    case _: EmptyTuple              => true
    case _: (a *: b *: c *: d *: t) => typedProduct[a] && typedProduct[b] && typedProduct[c] && typedProduct[d] && typedCases[t]
    case _: (h *: t)                => typedProduct[h] && typedCases[t]
  }

  private inline def typedPayloads[T](using m: Mirror.SumOf[T]): Boolean = typedCases[m.MirroredElemTypes]

  test("canonical errors and every nested reason carry typed payloads") {
    expect(typedPayloads[CanonicalError], "canonical error payloads")
      .and(expect(typedPayloads[SchemaReason], "schema reason payloads"))
      .and(expect(typedPayloads[JsonSyntaxReason], "JSON syntax reasons"))
      .and(expect(typedPayloads[NonCanonicalReason], "canonicality reasons"))
      .and(expect(typedPayloads[NotJson], "JSON representation reasons"))
      .and(expect(typedPayloads[NumberBound], "number bounds"))
      .and(expect(typedPayloads[UnsupportedItem], "unsupported CBOR items"))
      .and(expect(typedPayloads[JsonDecoderReason], "JSON decoder reasons"))
      .and(expect(typedPayloads[DecodeReason], "decoder reasons"))
      .and(expect(typedField[IntegerBound], "integer bounds"))
      .and(expect.same(false, typedField[Option[Any]]))
      .and(expect.same(false, typedField[BigInt]))
      .and(expect(typedPayloads[JsonPathSegment], "JSON decoder path segments"))
      .and(expect(typedPayloads[JsonKind], "JSON kinds"))
      .and(expect.same(false, typedField[Throwable]))
      .and(expect.same(false, typedField[Option[Throwable]]))
      .and(expect.same(false, typedField[String]))
      .and(expect.same(false, typedField[Option[String]]))
      .and(expect.same(false, typedField[List[String]]))
      .and(expect.same(false, typedField[Vector[String]]))
      .and(expect.same(false, typedField[(Int, String)]))
      .and(expect.same(false, typedField[Any]))
      .and(expect.same(true, typedField[(Long, Preview)]))
  }

  test("string mismatch constructors fail, with a positive constructor control") {
    val accepted = typeCheckErrors("import xyz.kd5ujc.core.canonical.*; CanonicalError.TypeMismatch(SchemaReason.ArrayLength(0, 1, None))")
    val rejected = typeCheckErrors("""xyz.kd5ujc.core.canonical.CanonicalError.TypeMismatch("bad")""")
    val legacy = typeCheckErrors("""xyz.kd5ujc.models.codec_errors.CanonicalError.TypeMismatch("bad")""")
    expect
      .same(List.empty, accepted)
      .and(expect.same(List(ErrorKind.Typer), rejected.map(_.kind)))
      .and(expect.same(List(ErrorKind.Typer), legacy.map(_.kind)))
  }

  test("schema refusals retain exact range and size bounds") {
    val cases: Vector[(Either[Codec.Refusal, CanonicalValue], SchemaReason)] = Vector(
      Codec.intRange(Some(BigInt(0)), Some(BigInt(7))).encode(BigInt(8)) -> SchemaReason
        .IntegerRange(false, 4, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(7)))),
      Codec.intIn(0, 12).encode(13) -> SchemaReason
        .IntegerRange(false, 4, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(12)))),
      Codec.longIn(0, 12).encode(-1) -> SchemaReason
        .IntegerRange(true, 1, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(12)))),
      Codec.intIn(0, 12).encode(-16) -> SchemaReason
        .IntegerRange(true, 5, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(12)))),
      Codec.longIn(0, 12).encode(Long.MinValue) ->
      SchemaReason.IntegerRange(true, 64, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(12)))),
      Codec.sizedBytes(2, Some(4)).encode(ByteVector.empty)     -> SchemaReason.ByteLength(0, 2, Some(4)),
      Codec.sizedText(2, Some(4)).encode("éé€")                 -> SchemaReason.TextLength(7, 2, Some(4)),
      Codec.vector(Codec.bool, 1, Some(2)).encode(Vector.empty) -> SchemaReason.ArrayLength(0, 1, Some(2)),
      Codec.matching(TextPattern.Hex).encode("123")             -> SchemaReason.PatternMismatch(TextPattern.Hex, Preview.of("123"))
    )
    cases.foldLeft(expect.same(9, cases.size)) {
      case (acc, (actual, expected)) =>
        acc.and(expect.same(Left(CanonicalError.TypeMismatch(expected)), actual))
    }
  }

  test("JSON decoder refusals hold bounded previews, a JSON kind and a bounded path") {
    val large = "x" * (1 << 20)
    val segments = Vector.tabulate(40)(i => if (i % 2 == 0) JsonPathSegment.Key(Preview.of(large)) else JsonPathSegment.Index(i.toLong))
    val path = JsonDecoderPath.of(segments)
    val reasons = Vector(
      JsonDecoderReason.WrongType(Preview.of(large), JsonKind.Object),
      JsonDecoderReason.MissingField,
      JsonDecoderReason.Custom(Preview.of(large))
    )
    val head = "x" * Preview.MaxCodePoints
    val rendered = Vector(
      s"JSON decoder refusal: expected $head…, got object at ",
      "JSON decoder refusal: missing field at ",
      s"JSON decoder refusal: \"$head\"… (UTF-8 length 1048576) at "
    ).map(_ + Vector.tabulate(16)(i => if (i % 2 == 0) s".$head…" else s"[$i]").mkString + "… (depth 40)")
    reasons
      .zip(rendered)
      .foldLeft(
        expect
          .same(segments.take(JsonDecoderPath.MaxSegments), path.segments)
          .and(expect.same(40, path.depth))
          .and(expect.same(true, path.truncated))
          .and(expect.same(16, JsonDecoderPath.MaxSegments))
          .and(expect.same((false, "<root>"), (JsonDecoderPath.of(Nil).truncated, JsonDecoderPath.of(Nil).short)))
          .and(expect.same(3, reasons.size))
      ) {
        case (acc, (reason, message)) =>
          val schema = SchemaReason.JsonDecoderRefusal(reason, Some(path))
          acc
            .and(expect.same(message, schema.message))
            .and(expect.same(s"TypeMismatch($message)", CanonicalError.TypeMismatch(schema).toString))
      }
  }

  test("a schema range's ends are held exactly within 128 bits, wider ends by sign and bit length") {
    val wide = BigInt(1) << 1000000
    val widest = (BigInt(1) << IntegerBound.MaxExactBits) - 1
    val codec = Codec.intRange(Some(BigInt(1)), Some(wide))
    val negative = Codec.intRange(Some(-wide), Some(BigInt(-1)))
    val exact = Codec.intRange(Some(-widest), Some(widest))
    expect
      .same(
        Left(
          CanonicalError.TypeMismatch(
            SchemaReason.IntegerRange(false, 0, Some(IntegerBound.of(BigInt(1))), Some(IntegerBound.Wide(false, 1000001)))
          )
        ),
        codec.encode(BigInt(0))
      )
      .and(
        expect.same(
          Left(
            DecodeFailure(
              Nil,
              DecodeReason.IntegerRange(false, 0, Some(IntegerBound.of(BigInt(1))), Some(IntegerBound.Wide(false, 1000001)))
            )
          ),
          codec.decoder.decode(CanonicalValue.CInt(0L))
        )
      )
      .and(
        expect.same(
          Left(
            CanonicalError.TypeMismatch(
              SchemaReason.IntegerRange(false, 1, Some(IntegerBound.Wide(true, 1000001)), Some(IntegerBound.of(BigInt(-1))))
            )
          ),
          negative.encode(BigInt(1))
        )
      )
      .and(expect.same(Right(CanonicalValue.CInt(2L)), codec.encode(BigInt(2))))
      .and(expect.same(Some(widest), Some(IntegerBound.of(widest)).collect { case IntegerBound.Exact(v) => v }))
      .and(expect.same(IntegerBound.Wide(false, 129), IntegerBound.of(widest + 1)))
      .and(expect.same(Some(-widest - 1), Some(IntegerBound.of(-widest - 1)).collect { case IntegerBound.Exact(v) => v }))
      .and(expect.same(IntegerBound.Wide(true, 129), IntegerBound.of(-widest - 2)))
      .and(expect.same(IntegerBound.Wide(true, 130), IntegerBound.of(-(BigInt(1) << 129))))
      .and(expect.same(IntegerBound.Wide(false, 130), IntegerBound.of(BigInt(1) << 129)))
      .and(
        expect.same(
          Left(
            CanonicalError.TypeMismatch(
              SchemaReason.IntegerRange(false, 129, Some(IntegerBound.of(-widest)), Some(IntegerBound.of(widest)))
            )
          ),
          exact.encode(widest + 1)
        )
      )
      .and(
        expect.same(
          "an integer of 0 bits outside 1..<1000001-bit integer>",
          SchemaReason.IntegerRange(false, 0, Some(IntegerBound.of(BigInt(1))), Some(IntegerBound.of(wide))).message
        )
      )
  }

  test("a pattern refusal names the profile's pattern by its case, the encoder's and the decoder's alike") {
    val refusals = TextPattern.values.toList.map { pattern =>
      val codec = Codec.matching(pattern)
      (codec.encode("Z"), codec.decoder.decode(CanonicalValue.text("Z").fixture), pattern)
    }
    refusals.foldLeft(expect.same(4, refusals.size)) {
      case (acc, (encoded, decoded, pattern)) =>
        acc
          .and(expect.same(Left(CanonicalError.TypeMismatch(SchemaReason.PatternMismatch(pattern, Preview.of("Z")))), encoded))
          .and(expect.same(Left(DecodeFailure(Nil, DecodeReason.PatternMismatch(pattern, Preview.of("Z")))), decoded))
    }
  }

  test("an exact integer bound is a fresh copy, never the instance a codec was given") {
    val supplied = BigInt(new Heavy)
    val refused = Codec.intRange(Some(supplied), None).encode(BigInt(0))
    val held = refused match {
      case Left(CanonicalError.TypeMismatch(SchemaReason.IntegerRange(_, _, Some(IntegerBound.Exact(v)), None))) => Some(v)
      case _                                                                                                     => None
    }
    expect
      .same(Left(CanonicalError.TypeMismatch(SchemaReason.IntegerRange(false, 0, Some(IntegerBound.of(BigInt(1) << 64)), None))), refused)
      .and(expect.same(Some(BigInt(1) << 64), held))
      .and(expect.same(Some(false), held.map(_.bigInteger.isInstanceOf[Heavy])))
      .and(expect.same(1 << 20, new Heavy().payload.length))
  }

  test("a decoder path keeps its bound even from a collection whose own take returns everything") {
    val path = JsonDecoderPath.of(new Greedy(40))
    expect
      .same(Vector.tabulate(JsonDecoderPath.MaxSegments)(i => JsonPathSegment.Index(i.toLong)), path.segments)
      .and(expect.same((40, true), (path.depth, path.truncated)))
      .and(expect.same(40, new Greedy(40).take(JsonDecoderPath.MaxSegments).size))
  }

  test("a generated enumeration refuses an unknown integer by its bit length and previewed name") {
    expect.same(
      Left(DecodeFailure(Nil, DecodeReason.UnknownEnumInteger(Preview.of("TrieChildren"), false, 3))),
      xyz.kd5ujc.models.trie.TrieChildren.codec.decoder.decode(CanonicalValue.CInt(4L))
    )
  }

  test("schema and canonical validation retain their refusal precedence") {
    val huge = BigInt(1) << CanonicalValue.MaxIntegerBits
    expect
      .same(
        Left(
          CanonicalError.TypeMismatch(
            SchemaReason.IntegerRange(false, huge.bitLength, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(7))))
          )
        ),
        Codec.intRange(Some(BigInt(0)), Some(BigInt(7))).encode(huge)
      )
      .and(expect.same(Left(CanonicalError.IntegerTooWide(CanonicalValue.MaxIntegerBits.toLong)), Codec.intRange(None, None).encode(huge)))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), Codec.sizedText(2, Some(4)).encode("\ud800")))
      .and(
        expect.same(
          Left(CanonicalError.TypeMismatch(SchemaReason.PatternMismatch(TextPattern.Hex, Preview.of("\ud800")))),
          Codec.matching(TextPattern.Hex).encode("\ud800")
        )
      )
  }
}
