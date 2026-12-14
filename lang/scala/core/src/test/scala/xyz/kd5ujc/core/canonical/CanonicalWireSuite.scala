package xyz.kd5ujc.core.canonical

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.effect.IO
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalWire.given
import xyz.kd5ujc.core.hash.{DomainTag, Sha256, TaggedHash}
import xyz.kd5ujc.models.canonical_vectors._
import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.{codec_errors => wire}
import xyz.kd5ujc.test.fixture

import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/**
 * The reference's native codec errors as their wire views (conformance.md section 6): each projection case by case, a
 * decode failure's path bounded as the wire holds it, and every refusal row of `canonical_encoding_v3.json` read back
 * through the generated codec as exactly the reference's own refusal, projected.
 */
object CanonicalWireSuite extends SimpleIOSuite {

  private def project[N, W](n: N)(using p: WireProjection[N, W]): W = p.wire(n)

  final case class ReadFailure(cause: CanonicalError | DecodeFailure) extends RuntimeException(cause.toString)

  pureTest("every schema reason projects onto its wire case, field by field") {
    val path = JsonDecoderPath.of(Vector(JsonPathSegment.Key(Preview.of("n")), JsonPathSegment.Index(2)))
    val cases: List[(SchemaReason, wire.SchemaReason)] = List(
      SchemaReason.ScaleBound(-1, 10000) -> wire.SchemaReason.ScaleBound(-1, 10000),
      SchemaReason.JsonDecoderRefusal(JsonDecoderReason.WrongType(Preview.of("Int"), JsonKind.String), Some(path)) ->
      wire.SchemaReason.JsonDecoderRefusal(
        wire.JsonDecoderReason.WrongType(Preview.of("Int"), wire.JsonKind.Text),
        wire.JsonDecoderPath.Path(Vector(PathSegment.Key(Preview.of("n")), PathSegment.Index(2)), 2)
      ),
      SchemaReason.JsonDecoderRefusal(JsonDecoderReason.MissingField, None) ->
      wire.SchemaReason.JsonDecoderRefusal(wire.JsonDecoderReason.MissingField, wire.JsonDecoderPath.Unnamed),
      SchemaReason.IntegerRange(false, 65, Some(IntegerBound.of(0)), Some(IntegerBound.of(-(BigInt(1) << 200)))) ->
      wire.SchemaReason.IntegerRange(false, 65, Some(wire.IntegerBound.Exact(0)), Some(wire.IntegerBound.Wide(true, 201))),
      SchemaReason.ByteLength(0, 1, Some(8))  -> wire.SchemaReason.ByteLength(0, 1, Some(8)),
      SchemaReason.TextLength(7, 2, None)     -> wire.SchemaReason.TextLength(7, 2, None),
      SchemaReason.ArrayLength(9, 1, Some(4)) -> wire.SchemaReason.ArrayLength(9, 1, Some(4)),
      SchemaReason.PatternMismatch(TextPattern.Hex0x, Preview.of("Z")) -> wire.SchemaReason
        .PatternMismatch(wire.ProfilePattern.Hex0x, Preview.of("Z")),
      SchemaReason.Misuse(wire.CodecMisuse.SchemaSizeBounds) -> wire.SchemaReason.Misuse(wire.CodecMisuse.SchemaSizeBounds)
    )
    cases.foldLeft(expect.same(9, cases.size)) { case (acc, (native, view)) => acc.and(expect.same(view, project(native))) }
  }

  pureTest("each profile pattern projects onto the member written as its source") {
    expect.same(
      TextPattern.values.toList.map(p => Some(project[TextPattern, wire.ProfilePattern](p))),
      TextPattern.values.toList.map(p => wire.ProfilePattern.fromWire(p.source))
    )
  }

  pureTest("a decode failure's wire form keeps its first 16 path steps and its whole depth") {
    val steps = List.tabulate(20)(i => if (i % 2 == 0) PathSegment.Key(Preview.of(s"k$i")) else PathSegment.Index(i.toLong))
    val failure = DecodeFailure(steps, DecodeReason.PatternMismatch(TextPattern.Decimal, Preview.of("x")))
    expect.same(
      wire.DecodeRefusal
        .Decode(wire.DecodeReason.PatternMismatch(wire.ProfilePattern.Decimal, Preview.of("x")), steps.take(16).toVector, 20),
      project(failure)
    )
  }

  pureTest("a decode reason's literal and nested canonical refusal project typed") {
    expect
      .same(wire.DecodeReason.IntegerLiteral(wire.IntegerBound.Exact(7), true, 33219), project(DecodeReason.IntegerLiteral(7, true, 33219)))
      .and(
        expect.same(
          wire.DecodeReason.Canonical(wire.CanonicalError.TypeMismatch(wire.SchemaReason.ArrayLength(0, 1, None))),
          project(DecodeReason.Canonical(CanonicalError.TypeMismatch(SchemaReason.ArrayLength(0, 1, None))))
        )
      )
      .and(
        expect.same(
          wire.DecodeReason.ExpectedType(Vector(wire.ValueKind.Map, wire.ValueKind.Text), wire.ValueKind.Int),
          project(DecodeReason.ExpectedType(Vector(ValueKind.Map, ValueKind.Text), ValueKind.Int))
        )
      )
  }

  pureTest("a byte budget's refusal is encode-error's or render-error's TooLarge, its limit as applied") {
    expect
      .same(wire.EncodeError.TooLarge(4), project(Cbor.TooLarge(4)))
      .and(
        expect
          .same(wire.RenderError.TooLarge(5), project[CanonicalJson.RenderError, wire.RenderError](CanonicalJson.RenderError.TooLarge(5)))
      )
      .and(
        expect.same(
          wire.RenderError.Canonical(wire.CanonicalError.NotJsonRepresentable(NotJson.Bytes)),
          project[CanonicalJson.RenderError, wire.RenderError](
            CanonicalJson.RenderError.Canonical(CanonicalError.NotJsonRepresentable(NotJson.Bytes))
          )
        )
      )
  }

  private val vectors: IO[CanonicalVectors] =
    IO.blocking(new String(Files.readAllBytes(Paths.get("shared", "vectors", "canonical_encoding_v3.json")), UTF_8))
      .flatMap(text => CanonicalJson.parse(text).flatMap(CanonicalVectors.codec.decoder.decode(_)).leftMap(ReadFailure(_)).liftTo[IO])

  test("every refusal row reads back as the reference's own refusal, whole") {
    vectors.map { v =>
      val json = v.json.collect {
        case r: CanonicalJsonRejected =>
          expect.same(Left(r.error), CanonicalJson.parse(r.json).leftMap(project[CanonicalError, wire.CanonicalError]))
      }
      val cbor = v.cborRejections.map(r =>
        expect.same(Left(r.error), Cbor.decode(ByteVector.fromValidHex(r.cbor)).leftMap(project[CanonicalError, wire.CanonicalError]))
      )
      val render = v.renderRejections.map(r =>
        expect.same(
          Left(r.error),
          CanonicalJson
            .render(Cbor.decode(ByteVector.fromValidHex(r.cbor)).fixture)
            .leftMap(project[CanonicalJson.RenderError, wire.RenderError])
        )
      )
      val contentHash = TaggedHash[Sha256](DomainTag(v.contentHashTag).fixture)
      val limits = v.limits.map { r =>
        val value = BuiltValues.limitValue(r.value, r.steps.getOrElse(Vector.empty).map(w => w.template -> w.times)).fixture
        // a limit past a Long is past the ceiling: saturated, never wrapped, so the SDK applies its own ceiling
        val max = r.maxBytes.min(BigInt(Long.MaxValue)).toLong
        // the outcome and the whole output: the encoding's or the digest's hex, or the rendered text
        def encoded(within: Either[Cbor.TooLarge, ByteVector]): (CanonicalLimitOutcome, Option[String]) =
          within.fold(e => CanonicalLimitEncodeRefusal(project(e)) -> None, b => CanonicalLimitOutcome.Accepted -> Some(b.toHex))
        def rendered(within: Either[CanonicalJson.RenderError, String]): (CanonicalLimitOutcome, Option[String]) =
          within.fold(
            e => CanonicalLimitRenderRefusal(project[CanonicalJson.RenderError, wire.RenderError](e)) -> None,
            s => CanonicalLimitOutcome.Accepted -> Some(s)
          )
        // the budgeted form, and the form without a limit where the row's limit is past the ceiling
        val (outcome, unbudgeted) = r.encoding match {
          case CanonicalLimitEncoding.Cbor =>
            encoded(Cbor.encodeWithin(value, max)) -> Option.when(max >= Cbor.MaxEncodedBytes)(encoded(Cbor.encode(value)))
          case CanonicalLimitEncoding.Json =>
            rendered(CanonicalJson.renderWithin(value, max)) ->
            Option.when(max >= CanonicalJson.MaxRenderBytes)(rendered(CanonicalJson.render(value)))
          case CanonicalLimitEncoding.ContentHash =>
            encoded(contentHash.valueWithin(value, max).map(_.bytes)) ->
            Option.when(max >= Cbor.MaxEncodedBytes)(encoded(contentHash.value(value).map(_.bytes)))
        }
        val expected = r.outcome -> r.output
        expect
          .same(r.name -> expected, r.name -> outcome)
          .and(expect.same(r.name -> unbudgeted.map(_ => expected), r.name -> unbudgeted))
      }
      // a typed encoder's text-keyed map (canonical-encoding.md section 2), of integers in 0..0 or of maps of nulls: the
      // entries, in maps that keep them in UTF-16 order whatever order the row gives them in, give the row's outcome,
      // the refusal of a map's count as it opens or the first refusal in the canonical order of the encoded keys, whole,
      // or its encoding exactly
      val zeros = Codec.textMap(Codec.longIn(0L, 0L))
      val nullMaps = Codec.textMap(Codec.textMap(Codec.any))
      def typedOutcome(result: Either[Codec.Refusal, CanonicalValue]): (CanonicalTypedMapOutcome, Option[String]) =
        (result match {
          case Left(e: CanonicalError) => CanonicalTypedMapRefusal(project[CanonicalError, wire.CanonicalError](e))
          case Left(e: Cbor.TooLarge)  => CanonicalLimitEncodeRefusal(project(e))
          case Right(_)                => CanonicalTypedMapOutcome.Accepted
        }) -> result.toOption.map(Cbor.encode(_).fixture.toHex)
      val typedMaps = v.typedMaps.map {
        case r: CanonicalTypedMapCase =>
          val entries = CanonicalEntries.from(r.entries.map(e => e.key -> e.value.toLong)).fixture
          expect.same(r.name -> (r.outcome -> r.output), r.name -> typedOutcome(zeros.encodeWithin(entries, r.budget.toLong)))
        case r: CanonicalTypedNullMapsCase =>
          val maps = CanonicalEntries
            .from(r.maps.map { m =>
              m.key -> CanonicalEntries.from(m.nulls.map(t => t.text * t.times.toInt -> (CanonicalValue.CNull: CanonicalValue))).fixture
            })
            .fixture
          expect.same(r.name -> (r.outcome -> r.output), r.name -> typedOutcome(nullMaps.encodeWithin(maps, r.budget.toLong)))
      }
      val (integerRows, nullRows) = v.typedMaps.partitionMap {
        case r: CanonicalTypedMapCase      => Left(r.outcome)
        case r: CanonicalTypedNullMapsCase => Right(r.outcome)
      }
      val accepted = (integerRows ++ nullRows).count(_ == CanonicalTypedMapOutcome.Accepted)
      (json ++ cbor ++ render ++ limits ++ typedMaps).foldLeft(
        expect.same(
          (67, 80, 3, 28, 11, 3, 2),
          (json.size, cbor.size, render.size, limits.size, integerRows.size, nullRows.size, accepted)
        )
      )(_ and _)
    }
  }
}
