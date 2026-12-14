package xyz.kd5ujc.models

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.syntax.all._

import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalJson, CanonicalValue, Codec, DecodeFailure, DecodeReason, Preview, TextPattern}
import xyz.kd5ujc.models.codec_errors.PathSegment

import weaver.SimpleIOSuite

/**
 * Every committed conformance vector file conforms to its schema (shared/schemas/<name>-vectors.cddl), and the
 * generated types hold all of it: decode then encode gives back the same canonical JSON, so nothing in a vector file
 * escapes its schema.
 */
object VectorSchemasSuite extends SimpleIOSuite {

  private def read(path: String): String = new String(Files.readAllBytes(Paths.get(path)), UTF_8)

  private val files: List[(String, Codec[?])] = List(
    "bloom_v1.json"              -> bloom_vectors.BloomVectors.codec,
    "canonical_encoding_v3.json" -> canonical_vectors.CanonicalVectors.codec,
    "diagnostics_v1.json"        -> diagnostic_vectors.DiagnosticVectors.codec,
    "merkle_v3.json"             -> merkle_vectors.MerkleVectors.codec,
    "trie_v3.json"               -> trie_vectors.TrieVectors.codec,
    "poseidon_v1.json"           -> poseidon_vectors.PoseidonVectors.codec,
    "refusals_v3.json"           -> refusal_vectors.RefusalVectors.codec,
    "jlvm_v3.json"               -> jlvm_vectors.JlvmVectors.codec,
    "signing_v3.json"            -> signing_vectors.SigningVectors.codec,
    "vrf_v2.json"                -> vrf_vectors.VrfVectors.codec,
    "kes_v2.json"                -> kes_vectors.KesVectors.codec,
    "sigma_v1.json"              -> sigma_vectors.SigmaVectors.codec,
    "sigma_dilf4s_v2.json"       -> sigma_dilf4s_vectors.SigmaDilf4sVectors.codec,
    "sigma_refusals_v3.json"     -> sigma_refusal_vectors.SigmaRefusalVectors.codec,
    "versioned_trie_v3.json"     -> versioned_trie_vectors.VersionedTrieVectors.codec,
    "zk_jlvm_v3.json"            -> zk_jlvm_vectors.ZkJlvmVectors.codec,
    "zk_v2.json"                 -> zk_vectors.ZkVectors.codec
  )

  private def lossless[A](codec: Codec[A], json: String): Either[Codec.Refusal | DecodeFailure | CanonicalJson.RenderError, Boolean] =
    for {
      value   <- CanonicalJson.parse(json)
      decoded <- codec.decoder.decode(value)
      again   <- codec.encode(decoded)
      before  <- CanonicalJson.render(value)
      after   <- CanonicalJson.render(again)
    } yield before == after

  pureTest("every vector file in shared/vectors has a schema") {
    val present = Option(Paths.get("shared", "vectors").toFile.list()).fold(List.empty[String])(_.toList.filter(_.endsWith(".json")))
    expect.same(present.sorted, files.map(_._1).sorted)
  }

  private val Versioned = "[a-z0-9_]+_v([0-9]+)\\.json".r

  pureTest("every vector file's version is the number in its name, which its schema's literal holds") {
    files.foldMap {
      case (file, _) =>
        val named = file match {
          case Versioned(n) => Some(BigInt(n))
          case _            => None
        }
        // a file that does not parse keeps its typed cause in the comparison
        val recorded = CanonicalJson.parse(read(s"shared/vectors/$file")).map {
          case m: CanonicalValue.CMap => m.entries.get("version").collect { case CanonicalValue.CInt(n) => n }
          case _                      => None
        }
        expect
          .same(file -> named.asRight[CanonicalError], file -> recorded)
          .and(expect(named.isDefined, s"$file names no version"))
    }
  }

  files.foreach {
    case (file, codec) =>
      pureTest(s"$file conforms to its schema and round-trips losslessly") {
        expect.same(Right(true), lossless(codec, read(s"shared/vectors/$file")))
      }
  }

  pureTest("schema violations are reported with the failing path") {
    val bad = read("shared/vectors/merkle_v3.json").replaceFirst("\"leaves\"\\s*:\\s*\\[\\s*\"", "\"leaves\": [\"zz")
    val result =
      CanonicalJson.parse(bad).flatMap(merkle_vectors.MerkleVectors.codec.decoder.decode(_))
    result match {
      case Left(f: DecodeFailure) =>
        expect
          .same(List(PathSegment.Key(Preview.of("leaves")), PathSegment.Index(0)), f.path)
          .and(
            expect.same(DecodeReason.PatternMismatch(TextPattern.Hex, Preview.of("zz")), f.reason)
          )
      case other => failure(s"expected a schema failure at leaves.[0], got $other")
    }
  }
}
