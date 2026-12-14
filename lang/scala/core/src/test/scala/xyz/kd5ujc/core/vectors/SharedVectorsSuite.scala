package xyz.kd5ujc.core.vectors

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Files

import cats.effect.IO
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalWire.given
import xyz.kd5ujc.core.canonical.{BuiltValues, CanonicalError, CanonicalJson, Cbor, DecodeFailure, WireProjection}
import xyz.kd5ujc.models.canonical_vectors.{
  CanonicalLimitEncodeRefusal,
  CanonicalLimitEncoding,
  CanonicalLimitOutcome,
  CanonicalVectors => WireVectors
}
import xyz.kd5ujc.models.codec_errors.EncodeError
import xyz.kd5ujc.test.fixture

import weaver.SimpleIOSuite

object SharedVectorsSuite extends SimpleIOSuite {

  test("committed canonical-encoding vectors match the reference implementation") {
    IO(new String(Files.readAllBytes(CanonicalVectors.path), UTF_8)).map { committed =>
      expect(
        committed == CanonicalVectors.render,
        s"${CanonicalVectors.path} is stale; regenerate with: tools/sbt \"core/Test/runMain xyz.kd5ujc.core.vectors.CanonicalVectorGen\""
      )
    }
  }

  final case class ReadFailure(cause: CanonicalError | DecodeFailure) extends RuntimeException(cause.toString)

  test("all CBOR byte-limit rows pin the exact measured length or refusal and limit") {
    IO.blocking(new String(Files.readAllBytes(CanonicalVectors.path), UTF_8))
      .flatMap(text => CanonicalJson.parse(text).flatMap(WireVectors.codec.decoder.decode(_)).leftMap(ReadFailure(_)).liftTo[IO])
      .flatMap { vectors =>
        val rows = vectors.limits.filter(_.encoding == CanonicalLimitEncoding.Cbor)
        rows.traverse { row =>
          IO(BuiltValues.limitValue(row.value, row.steps.getOrElse(Vector.empty).map(w => w.template -> w.times)).fixture).map { value =>
            // a limit past a Long is past the ceiling: saturated, never wrapped, so the SDK applies its own ceiling
            val measured = Cbor.encodedLengthWithin(value, row.maxBytes.min(BigInt(Long.MaxValue)).toLong)
            val outcome: CanonicalLimitOutcome = measured.fold(
              e => CanonicalLimitEncodeRefusal(WireProjection[Cbor.TooLarge, EncodeError].wire(e)),
              _ => CanonicalLimitOutcome.Accepted
            )
            expect
              .same(row.name -> row.outcome, row.name -> outcome)
              .and(expect.same(row.name -> row.output.map(_.length.toLong / 2), row.name -> measured.toOption))
          }
        }.map(_.foldLeft(expect.same(28, vectors.limits.size).and(expect.same(11, rows.size)))(_ and _))
      }
  }
}
