package xyz.kd5ujc.dilf4s.internal

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}
import java.util.OptionalInt

import cats.effect.IO
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalJson, Cbor, DecodeFailure}
import xyz.kd5ujc.dilf4s.error.{
  CanonicalError => JCanonical,
  Preview => JPreview,
  ProfilePattern => JProfilePattern,
  SchemaReason => JReason
}
import xyz.kd5ujc.models.versioned_trie.StateKey
import xyz.kd5ujc.models.versioned_trie_vectors.{VersionedTrieVectors, VtSchemaOutcome, VtSchemaRefusal}
import xyz.kd5ujc.models.{codec_errors => wire}

import weaver.SimpleIOSuite

/**
 * `versioned_trie_v3.json`'s state-key `schema` rows through the Java binding's error adapter: the reference's typed
 * encoder of the schema's state key (its size, then its pattern) runs on each key, its refusal mapped by
 * `Errors.canonicalError`, and compared whole to the Java record the row's error describes. The Java API has no entry
 * point of its own that encodes a model, so the adapter is what the binding contributes.
 */
object StateKeySchemaSuite extends SimpleIOSuite {

  final case class ReadFailure(cause: CanonicalError | DecodeFailure) extends RuntimeException(cause.toString)

  private def pattern(p: wire.ProfilePattern): JProfilePattern = p match {
    case wire.ProfilePattern.Hex      => JProfilePattern.HEX
    case wire.ProfilePattern.Hex0x    => JProfilePattern.HEX0X
    case wire.ProfilePattern.Decimal  => JProfilePattern.DECIMAL
    case wire.ProfilePattern.StateKey => JProfilePattern.STATE_KEY
  }

  /** The Java record a row's error names: a state key is refused by its size, then by its pattern. */
  private def expected(e: wire.CanonicalError): Option[JCanonical] = e match {
    case wire.CanonicalError.TypeMismatch(wire.SchemaReason.TextLength(actual, lower, upper)) =>
      Some(new JCanonical.TypeMismatch(new JReason.TextLength(actual, lower, upper.fold(OptionalInt.empty())(OptionalInt.of))))
    case wire.CanonicalError.TypeMismatch(wire.SchemaReason.PatternMismatch(p, actual)) =>
      Some(new JCanonical.TypeMismatch(new JReason.PatternMismatch(pattern(p), new JPreview(actual.head, actual.length, actual.truncated))))
    case _ => None
  }

  test("every state-key schema row reaches Java as the whole typed refusal") {
    IO.blocking(new String(Files.readAllBytes(Paths.get(System.getProperty("dilf4s.vectors"), "versioned_trie_v3.json")), UTF_8))
      .flatMap(text => CanonicalJson.parse(text).flatMap(VersionedTrieVectors.codec.decoder.decode(_)).leftMap(ReadFailure(_)).liftTo[IO])
      .map { v =>
        val checks = v.stateKeys.map { row =>
          // a state key is far lighter than the encoding budget: an encoder's TooLarge would be kept as itself, unexpected
          val got: Either[JCanonical | Cbor.TooLarge, Unit] = StateKey.codec.encode(row.key).void.leftMap {
            case c: CanonicalError => Errors.canonicalError(c)
            case t: Cbor.TooLarge  => t
          }
          val want: Option[Either[JCanonical | Cbor.TooLarge, Unit]] = row.schema match {
            case VtSchemaOutcome.Accepted => Some(Right(()))
            case VtSchemaRefusal(error)   => expected(error).map(Left(_))
          }
          expect.same(row.key -> want, row.key -> Some(got))
        }
        val refused = v.stateKeys.count(_.schema != VtSchemaOutcome.Accepted)
        checks.foldLeft(expect.same((34, 23), (v.stateKeys.size, refused)))(_ and _)
      }
  }
}
