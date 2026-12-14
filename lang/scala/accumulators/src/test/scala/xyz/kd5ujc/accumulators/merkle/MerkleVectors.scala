package xyz.kd5ujc.accumulators.merkle

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}

import xyz.kd5ujc.accumulators.{ProofFixture, ValueCommitment}
import xyz.kd5ujc.core.canonical.{CanonicalJson, CanonicalValue, DecodeFailure, DecodeReason, IntegerBound, Preview}
import xyz.kd5ujc.core.hash.{HashError, Sha256}
import xyz.kd5ujc.core.vectors.CanonicalVectors
import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.merkle_vectors.MerkleProofKind

import io.circe.Json
import io.circe.syntax._
import scodec.bits.{ByteVector, hex}
import weaver.SimpleIOSuite

/** Conformance vectors for docs/specs/merkle.md, over the Certificate Transparency test leaves. */
object MerkleVectors {

  val path: Path = Paths.get("shared", "vectors", "merkle_v3.json")

  val leaves: Vector[ByteVector] = Vector(
    hex"",
    hex"00",
    hex"10",
    hex"2021",
    hex"3031",
    hex"40414243",
    hex"5051525354555657",
    hex"606162636465666768696a6b6c6d6e6f"
  )

  /**
   * Values committed as leaves (section 2): byte strings, and values whose CBOR equals those bytes, as JSON text. The
   * bytes `6161` and the text "a" (CBOR `6161`) must commit apart.
   */
  val committedBytes: Vector[ByteVector] = Vector(hex"", hex"6161", hex"f6")
  val committedJson: Vector[String] =
    Vector("\"a\"", "null", "0", "-1", "0.5", "[]", "[1,[2]]", "{\"b\":1,\"a\":[true,false]}", "18446744073709551616")

  private def commitment(v: CanonicalValue, m: MerkleHashing[Sha256]): Json = {
    val c = ValueCommitment.bytes(v).fold(e => throw ProofFixture.Failure(e), identity)
    Json.obj(
      "cbor"       -> xyz.kd5ujc.core.canonical.CanonicalGens.encoded(v).toHex.asJson,
      "commitment" -> c.toHex.asJson,
      "leafHash"   -> m.leaf(c).hex.asJson
    )
  }

  /**
   * The value commitment within a limit (merkle.md §2; canonical-encoding.md §4), by `ValueCommitment.bytesWithin`: a
   * nested value one byte under its commitment's length (tag and encoding), at it and one over; a byte string, whose
   * commitment is its tag and raw bytes (25 for 24 bytes), never its encoding (26); and a limit past the ceiling,
   * applied as it, for a value within it and one past it, built with shared parts (CanonicalVectors.Shared).
   */
  val commitmentLimits: List[(String, CanonicalVectors.Shared, List[Long])] = {
    val nested = CanonicalJson
      .parse("""{"b":[1,0.5,true,null,"é"],"a":{"k":-18446744073709551617}}""")
      .fold(e => throw ProofFixture.Failure(e), identity)
    val n = 1L + xyz.kd5ujc.core.canonical.CanonicalGens.encoded(nested).size
    val beyond = CanonicalVectors.beyondCeiling
    List(
      (
        "a nested value: one byte under its tag and encoding, at them and one over",
        CanonicalVectors.Shared.of(nested),
        List(n - 1, n, n + 1)
      ),
      (
        "24 bytes: committed as the tag and the raw bytes, 25, not the tag and their encoding, 26",
        CanonicalVectors.Shared.of(CanonicalValue.bytes(ByteVector.fill(24)(0xab))),
        List(24L, 25L, 26L)
      ),
      ("a value within a limit past the ceiling, which is applied as the ceiling", CanonicalVectors.Shared.of(nested), List(beyond)),
      (
        "a value past the ceiling, built with shared parts: TooLarge at the ceiling, from its weight",
        CanonicalVectors.Shared.pastCeiling,
        List(beyond)
      )
    )
  }

  private def commitmentLimit(name: String, v: CanonicalVectors.Shared, maxBytes: Long): Json = {
    import xyz.kd5ujc.core.canonical.CanonicalWire.given
    val result = ValueCommitment.bytesWithin(v.value, maxBytes)
    Json.fromFields(
      List("name" -> name.asJson, "value" -> v.leafHex.asJson) ++ Option
        .when(v.wraps.nonEmpty)("steps" -> v.wrapsHex.map { case (t, n) => Json.obj("template" -> t.asJson, "times" -> n.asJson) }.asJson)
        .toList ++ List(
        "maxBytes" -> maxBytes.asJson,
        "outcome"  -> result.fold(e => Json.obj("encodeError" -> ProofFixture.wireJson(e)), _ => "accepted".asJson)
      ) ++ result.toOption.map(c => "commitment" -> c.toHex.asJson).toList
    )
  }

  private def hexOrDie(e: Either[MerkleError, xyz.kd5ujc.core.canonical.CanonicalValue]): Json =
    e.fold(err => throw ProofFixture.Failure(err), v => xyz.kd5ujc.core.canonical.CanonicalGens.encoded(v).toHex.asJson)

  private def proofValue(fields: (String, CanonicalValue)*): CanonicalValue =
    CanonicalValue.map(fields).fold(e => throw ProofFixture.Failure(e), identity)

  private def digests(sizes: Long*): CanonicalValue =
    CanonicalValue
      .array(sizes.map(n => CanonicalValue.bytes(ByteVector.fill(n)(0x11))).toVector)
      .fold(e => throw ProofFixture.Failure(e), identity)

  private def int(i: BigInt): CanonicalValue = xyz.kd5ujc.core.canonical.CanonicalGens.int(i)

  private val sha256 = xyz.kd5ujc.core.hash.Hasher[Sha256].algorithm

  /** A tree index or size outside `0..2^63 - 1`: the schema's refusal, at its field, by the integer's sign and bit length. */
  private def treeIndex(field: String, negative: Boolean, bits: Int): MerkleError =
    MerkleError.Encoding(
      MerkleError.EncodingReason.Decode(
        DecodeFailure(
          List(PathSegment.Key(Preview.of(field))),
          DecodeReason.IntegerRange(negative, bits, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(Long.MaxValue))))
        )
      )
    )

  private def pathDigest(index: Int, actual: Long): MerkleError =
    MerkleError.Encoding(
      MerkleError.EncodingReason.InvalidDigest(MerkleError.DigestSubject.Path(index), HashError.InvalidLength(sha256, 32L, actual))
    )

  private def decoderRefusal(reason: DecodeReason): MerkleError =
    MerkleError.Encoding(MerkleError.EncodingReason.Decode(DecodeFailure(Nil, reason)))

  /**
   * Proofs the decoders refuse, with the exact error each gives: an index not below the size is `IndexOutOfRange`, an
   * old size above the new is `InvalidSizes`, and a bad shape or digest is `Encoding`, retaining its cause. The vector
   * records the whole error, projected onto its wire view.
   */
  val malformed: List[(String, MerkleProofKind, CanonicalValue, MerkleError)] = {
    import MerkleProofKind.{Consistency, Inclusion}
    List(
      (
        "index-equals-size",
        Inclusion,
        proofValue("index" -> int(3), "size" -> int(3), "path" -> digests(32, 32)),
        MerkleError.IndexOutOfRange(3, 3)
      ),
      (
        "index-above-size",
        Inclusion,
        proofValue("index" -> int(9), "size" -> int(3), "path" -> digests(32, 32)),
        MerkleError.IndexOutOfRange(9, 3)
      ),
      ("empty-tree", Inclusion, proofValue("index" -> int(0), "size" -> int(0), "path" -> digests()), MerkleError.IndexOutOfRange(0, 0)),
      ("short-digest", Inclusion, proofValue("index" -> int(0), "size" -> int(2), "path" -> digests(31)), pathDigest(0, 31L)),
      ("negative-index", Inclusion, proofValue("index" -> int(-1), "size" -> int(2), "path" -> digests(32)), treeIndex("index", true, 1)),
      (
        "index-2-63",
        Inclusion,
        proofValue("index" -> int(BigInt(2).pow(63)), "size" -> int(2), "path" -> digests(32)),
        treeIndex("index", false, 64)
      ),
      (
        "index-minus-2-64",
        Inclusion,
        proofValue("index" -> int(-BigInt(2).pow(64)), "size" -> int(2), "path" -> digests(32)),
        treeIndex("index", true, 65)
      ),
      (
        "missing-size",
        Inclusion,
        proofValue("index" -> int(0), "path" -> digests(32)),
        decoderRefusal(DecodeReason.MissingKey(Preview.of("size")))
      ),
      ("old-above-new", Consistency, proofValue("old" -> int(5), "new" -> int(3), "path" -> digests(32)), MerkleError.InvalidSizes(5, 3)),
      ("old-above-empty", Consistency, proofValue("old" -> int(1), "new" -> int(0), "path" -> digests()), MerkleError.InvalidSizes(1, 0)),
      ("long-digest", Consistency, proofValue("old" -> int(1), "new" -> int(3), "path" -> digests(33)), pathDigest(0, 33L)),
      ("negative-old", Consistency, proofValue("old" -> int(-1), "new" -> int(3), "path" -> digests(32)), treeIndex("old", true, 1)),
      (
        "extra-field",
        Consistency,
        proofValue("old" -> int(1), "new" -> int(3), "path" -> digests(32), "x" -> int(0)),
        decoderRefusal(DecodeReason.UnknownKeys(1, Preview.of("x")))
      )
    )
  }

  /** A malformed row whose decoder no longer gives exactly its refusal. */
  final case class MalformedMismatch(name: String, expected: MerkleError, actual: Either[MerkleError, Unit])

  private def malformedRow(name: String, kind: MerkleProofKind, proof: CanonicalValue, expected: MerkleError): Json = {
    val decoded = kind match {
      case MerkleProofKind.Inclusion   => MerkleCodec.decodeInclusion[Sha256](proof).map(_ => ())
      case MerkleProofKind.Consistency => MerkleCodec.decodeConsistency[Sha256](proof).map(_ => ())
    }
    ProofFixture.get(Either.cond(decoded == Left(expected), (), MalformedMismatch(name, expected, decoded)))
    Json.obj(
      "name"  -> name.asJson,
      "kind"  -> kind.wire.asJson,
      "cbor"  -> xyz.kd5ujc.core.canonical.CanonicalGens.encoded(proof).toHex.asJson,
      "error" -> ProofFixture.wireJson(expected)
    )
  }

  def build: Json = {
    implicit val m: MerkleHashing[Sha256] = MerkleHashing.tagged[Sha256]
    val ct = MerkleHashing.rfc6962[Sha256]
    val trees = (0 to leaves.size).map(n => MerkleTree.fromLeafHashes[Sha256](leaves.take(n).map(m.leaf)))
    Json.obj(
      "spec"       -> "docs/specs/merkle.md".asJson,
      "version"    -> 3.asJson,
      "hash"       -> "SHA-256".asJson,
      "leaves"     -> leaves.map(_.toHex).asJson,
      "leafHashes" -> leaves.map(l => m.leaf(l).hex).asJson,
      "trees" -> trees.map { t =>
        val r = MerkleTree.fromLeafHashes[Sha256](leaves.take(t.size.toInt).map(ct.leaf))(using ct)
        Json.obj(
          "size"               -> t.size.asJson,
          "root"               -> t.root.hex.asJson,
          "rfc6962Root"        -> r.root.hex.asJson,
          "inclusion"          -> (0L until t.size).map(i => hexOrDie(t.inclusionProof(i).flatMap(MerkleCodec.encodeInclusion))).asJson,
          "consistency"        -> (0L to t.size).map(o => hexOrDie(t.consistencyProof(o).flatMap(MerkleCodec.encodeConsistency))).asJson,
          "rfc6962Inclusion"   -> (0L until r.size).map(i => hexOrDie(r.inclusionProof(i).flatMap(MerkleCodec.encodeInclusion))).asJson,
          "rfc6962Consistency" -> (0L to r.size).map(o => hexOrDie(r.consistencyProof(o).flatMap(MerkleCodec.encodeConsistency))).asJson
        )
      }.asJson,
      "valueCommitments" -> (committedBytes.map(CanonicalValue.bytes) ++
      committedJson.map(j => CanonicalJson.parse(j).fold(e => throw ProofFixture.Failure(e), identity))).map(commitment(_, m)).asJson,
      "commitmentLimits" -> commitmentLimits.flatMap { case (name, v, limits) => limits.map(commitmentLimit(name, v, _)) }.asJson,
      "malformed"        -> malformed.map { case (name, kind, proof, error) => malformedRow(name, kind, proof, error) }.asJson
    )
  }

  def render: String = build.spaces2 + "\n"
}

object MerkleVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    IO(Files.write(MerkleVectors.path, MerkleVectors.render.getBytes(UTF_8))).as(ExitCode.Success)
}

object MerkleVectorsSuite extends SimpleIOSuite {

  test("committed Merkle vectors match the reference implementation") {
    IO(new String(Files.readAllBytes(MerkleVectors.path), UTF_8)).map { committed =>
      expect(
        committed == MerkleVectors.render,
        s"${MerkleVectors.path} is stale; regenerate with: tools/sbt \"accumulators/Test/runMain xyz.kd5ujc.accumulators.merkle.MerkleVectorGen\""
      )
    }
  }

  test("each commitment limit row is the outcome of bytesWithin, and of bytes where the limit is past the ceiling") {
    import xyz.kd5ujc.core.canonical.{BuiltValues, Cbor, CanonicalWire}
    import xyz.kd5ujc.models.merkle_vectors.{MerkleCommitmentOutcome, MerkleCommitmentRefusal, MerkleVectors => Wire}
    IO(new String(Files.readAllBytes(MerkleVectors.path), UTF_8)).map { text =>
      val rows =
        CanonicalJson.parse(text).flatMap(Wire.codec.decoder.decode(_)).fold(e => throw ProofFixture.Failure(e), _.commitmentLimits)
      def outcome(r: Either[Cbor.TooLarge, ByteVector]): (MerkleCommitmentOutcome, Option[String]) =
        r.fold(e => MerkleCommitmentRefusal(CanonicalWire.tooLarge.wire(e)) -> None, c => MerkleCommitmentOutcome.Accepted -> Some(c.toHex))
      rows.foldLeft(expect.same(8, rows.size)) { (acc, r) =>
        val v = ProofFixture.get(BuiltValues.limitValue(r.value, r.steps.getOrElse(Vector.empty).map(w => w.template -> w.times)))
        // a limit past a Long is past the ceiling: saturated, never wrapped, so the SDK applies its own ceiling
        val max = r.maxBytes.min(BigInt(Long.MaxValue)).toLong
        acc
          .and(expect.same(r.name -> (r.outcome, r.commitment), r.name -> outcome(ValueCommitment.bytesWithin(v, max))))
          .and(
            expect.same(
              Option.when(max >= Cbor.MaxEncodedBytes)(r.name -> (r.outcome, r.commitment)),
              Option.when(max >= Cbor.MaxEncodedBytes)(r.name -> outcome(ValueCommitment.bytes(v)))
            )
          )
      }
    }
  }

  pureTest("proof encodings round-trip") {
    implicit val m: MerkleHashing[Sha256] = MerkleHashing.tagged[Sha256]
    val t = MerkleTree.fromLeafHashes[Sha256](MerkleVectors.leaves.map(m.leaf))
    val inc = t.inclusionProof(5).toOption.get
    val con = t.consistencyProof(3).toOption.get
    expect
      .same(Right(inc), MerkleCodec.encodeInclusion(inc).flatMap(v => MerkleCodec.decodeInclusion[Sha256](v)))
      .and(expect.same(Right(con), MerkleCodec.encodeConsistency(con).flatMap(v => MerkleCodec.decodeConsistency[Sha256](v))))
      .and(
        expect.same(
          Left(MerkleError.Encoding(MerkleError.EncodingReason.Decode(DecodeFailure(Nil, DecodeReason.MissingKey(Preview.of("index")))))),
          MerkleCodec.decodeInclusion[Sha256](xyz.kd5ujc.core.canonical.CanonicalValue.EmptyMap)
        )
      )
  }
}
