package xyz.kd5ujc.accumulators.schemas

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.syntax.all._

import scala.util.Random

import xyz.kd5ujc.accumulators.merkle.{MerkleCodec, MerkleError}
import xyz.kd5ujc.accumulators.trie.{TrieError, TrieProofs}
import xyz.kd5ujc.core.canonical.{CanonicalValue, Cbor, Codec, DecodeFailure}
import xyz.kd5ujc.core.hash.Sha256
import xyz.kd5ujc.models.bloom.BloomFilter
import xyz.kd5ujc.models.merkle.{MerkleConsistency, MerkleInclusion, MerkleLogState}
import xyz.kd5ujc.models.poseidon.PoseidonMerkleProof
import xyz.kd5ujc.models.storage.VersionedRecord
import xyz.kd5ujc.models.trie.{TrieChildren, TrieProof, TrieSegment}
import xyz.kd5ujc.models.versioned_trie.{
  VersionedTrieAt,
  VersionedTrieHead,
  VersionedTrieProof,
  VersionedTrieSnapshotHead,
  VersionedTrieSnapshotHistory,
  VersionedTrieVersion
}
import xyz.kd5ujc.modelsgen.{CddlParser, CddlSampler, GenError, QName, Schema}

import io.circe.{Json, parser}
import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/**
 * The generated wire models against everything else that defines the same bytes: the committed conformance vectors
 * (produced by the hand-written codecs), the hand-written decoders, CDDL-sampled instances and the specs' embedded
 * schemas. Generated decoders check shape only; the domain decoders remain the validators.
 */
object SchemaConformanceSuite extends SimpleIOSuite {

  private def read(path: String*): String = new String(Files.readAllBytes(Paths.get(path.mkString("/"))), UTF_8)
  private def json(path: String*): Json = parser.parse(read(path*)).toOption.get

  /** Why bytes do not round-trip through a generated codec: each typed refusal on the way, kept whole. */
  private type RoundTripFailure = Codec.Refusal | DecodeFailure

  /** decode -> generated decode -> generated encode gives back the same bytes. */
  private def roundTrip[A](codec: Codec[A], bytes: ByteVector): Either[RoundTripFailure, ByteVector] =
    for {
      value <- Cbor.decode(bytes)
      a     <- codec.decoder.decode(value)
      again <- codec.encode(a)
    } yield xyz.kd5ujc.core.canonical.CanonicalGens.encoded(again)

  /** The round-tripped bytes through a domain decoder, every refusal on the way kept whole. */
  private def domain[P](
    roundTripped: Either[RoundTripFailure, ByteVector],
    decode:       CanonicalValue => Either[MerkleError | TrieError, P]
  ): Either[RoundTripFailure | MerkleError | TrieError, P] =
    roundTripped.flatMap(Cbor.decode(_)).flatMap(decode)

  pureTest("every Merkle proof in merkle_v3.json round-trips byte-identically and stays valid for the domain decoder") {
    val trees = json("shared", "vectors", "merkle_v3.json").hcursor.downField("trees").as[List[Json]].toOption.get
    def proofs(kind: String) = trees.flatMap(_.hcursor.downField(kind).as[List[String]].toOption.get).map(ByteVector.fromValidHex(_))
    val (inc, con) = (proofs("inclusion"), proofs("consistency"))
    expect
      .same(36, inc.size)
      .and(expect.same(45, con.size))
      .and(inc.foldMap(b => expect.same(Right(b), roundTrip(MerkleInclusion.codec, b))))
      .and(con.foldMap(b => expect.same(Right(b), roundTrip(MerkleConsistency.codec, b))))
      .and(
        inc.foldMap(b => expect(domain(roundTrip(MerkleInclusion.codec, b), MerkleCodec.decodeInclusion[Sha256](_)).isRight))
      )
  }

  pureTest("every trie proof in trie_v3.json round-trips byte-identically and stays valid for the domain decoder") {
    val fixtures = json("shared", "vectors", "trie_v3.json").hcursor.downField("fixtures").as[List[Json]].toOption.get
    val proofs = fixtures.map(f => ByteVector.fromValidHex(f.hcursor.downField("proof").get[String]("cbor").toOption.get))
    expect(proofs.nonEmpty, "trie fixtures present")
      .and(proofs.foldMap(b => expect.same(Right(b), roundTrip(TrieProof.codec, b))))
      .and(
        proofs.foldMap(b => expect(domain(Right(b), TrieProofs.decode[Sha256](_)).isRight))
      )
  }

  private val schemas =
    List("merkle", "trie", "poseidon", "storage", "bloom", "crypto", "versioned-trie", "limits").map(m =>
      m -> read("shared", "schemas", s"$m.cddl")
    )

  private val codecs: Map[String, Codec[?]] = Map(
    "merkle-inclusion"                -> MerkleInclusion.codec,
    "merkle-consistency"              -> MerkleConsistency.codec,
    "trie-proof"                      -> TrieProof.codec,
    "trie-segment"                    -> TrieSegment.codec,
    "trie-children"                   -> TrieChildren.codec,
    "poseidon-merkle-proof"           -> PoseidonMerkleProof.codec,
    "merkle-log-state"                -> MerkleLogState.codec,
    "versioned-record"                -> VersionedRecord.codec,
    "bloom-filter"                    -> BloomFilter.codec,
    "versioned-trie-head"             -> VersionedTrieHead.codec,
    "versioned-trie-at"               -> VersionedTrieAt.codec,
    "versioned-trie-proof"            -> VersionedTrieProof.codec,
    "versioned-trie-version"          -> VersionedTrieVersion.codec,
    "versioned-trie-snapshot-head"    -> VersionedTrieSnapshotHead.codec,
    "versioned-trie-snapshot-history" -> VersionedTrieSnapshotHistory.codec
    // state keys are `.regexp` text, which the sampler cannot generate; versioned-trie deltas and snapshot state chunks
    // are round-tripped through the conformance vectors, VersionedTrieProofSuite and RestoreSuite instead
  )

  /** Samples must be canonical CBOR the generated decoder accepts and re-encodes exactly: a rejection is a bug. */
  pureTest("CDDL-sampled instances of every rule decode and re-encode byte-identically (no filtering)") {
    val schema = Schema.build(schemas.toVector.map { case (m, text) => m -> Vector(CddlParser.parse(text).toOption.get) })
    val sampler = new CddlSampler(schema, maxDepth = 5)
    codecs.toList.foldMap {
      case (rule, codec) =>
        val module = schemas.collectFirst { case (m, text) if text.linesIterator.exists(_.startsWith(s"$rule =")) => m }.getOrElse(rule)
        val rnd = new Random(20261029L + rule.hashCode.toLong)
        (1 to 200).toList.foldMap { _ =>
          val sample: Either[GenError | RoundTripFailure, ByteVector] = sampler.sample(QName(module, rule), rnd).map(ByteVector(_))
          val again: Either[GenError | RoundTripFailure, ByteVector] = sample.flatMap(roundTrip(codec, _))
          expect.same(sample, again).and(expect(sample.isRight, s"$rule sampled"))
        }
    }
  }

  pureTest("each spec embeds its schema verbatim") {
    List(
      "merkle"         -> "merkle.md",
      "trie"           -> "trie.md",
      "poseidon"       -> "zk.md",
      "storage"        -> "storage.md",
      "bloom"          -> "bloom.md",
      "crypto"         -> "signing.md",
      "versioned-trie" -> "versioned-trie.md"
    ).foldMap {
      case (m, spec) =>
        val schema = read("shared", "schemas", s"$m.cddl").trim
        val blocks = "(?s)```cddl\\n(.*?)```".r.findAllMatchIn(read("docs", "specs", spec)).map(_.group(1).trim).toList
        expect(blocks.contains(schema), s"docs/specs/$spec embeds shared/schemas/$m.cddl")
    }
  }

  pureTest("encoders refuse values outside the schema") {
    expect(MerkleInclusion.codec.encode(MerkleInclusion(-1L, 1L, Vector.empty)).isLeft, "negative index")
      .and(expect(TrieSegment.codec.encode(TrieSegment(-5L, ByteVector.empty)).isLeft, "negative bit length"))
      .and(expect.same(Right(xyz.kd5ujc.core.canonical.CanonicalValue.CInt(3)), TrieChildren.codec.encode(TrieChildren.Both)))
  }

}
