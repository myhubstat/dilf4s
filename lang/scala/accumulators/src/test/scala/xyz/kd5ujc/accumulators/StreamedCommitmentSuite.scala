package xyz.kd5ujc.accumulators

import xyz.kd5ujc.accumulators.merkle.{MerkleHashing, MerkleTree}
import xyz.kd5ujc.accumulators.trie.TrieHashing
import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalGens, CanonicalValue}
import xyz.kd5ujc.core.hash.{Keccak256, Sha256}

import scodec.bits.ByteVector
import weaver.SimpleIOSuite
import weaver.scalacheck.{CheckConfig, Checkers}

/**
 * Value leaves and trie values hash their commitment absorbed as it is written (`ValueCommitment.source`), as its bytes
 * kept whole (`ValueCommitment.bytes`) hash: `0x00 ‖ b` for a byte string, and `0x01 ‖ cbor(v)` for any other value
 * (merkle.md §2), its encoding as `Cbor.encode` keeps it. Both profiles, and both byte strings and other values.
 */
object StreamedCommitmentSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = CheckConfig.default.withMinimumSuccessful(300)

  /** The commitment's bytes from its definition, the value's encoding kept by `Cbor.encode`. */
  private def commitment(v: CanonicalValue): ByteVector =
    v match {
      case CBytes(b) => 0x00.toByte +: b
      case other     => 0x01.toByte +: CanonicalGens.encoded(other)
    }

  private def same(name: String, v: CanonicalValue): weaver.Expectations = {
    val buffered = commitment(v)
    val tagged = MerkleHashing.tagged[Sha256]
    val rfc = MerkleHashing.rfc6962[Keccak256]
    expect(ValueCommitment.bytes(v) == Right(buffered), s"$name: the commitment")
      .and(expect(MerkleTree.leaf[Sha256, CanonicalValue](v) == Right(tagged.leaf(buffered)), s"$name: a tagged leaf"))
      .and(
        expect(
          rfc.leafOf(ValueCommitment.source(v).fold(e => throw ProofFixture.Failure(e), identity)) == rfc.leaf(buffered),
          s"$name: an RFC 6962 leaf"
        )
      )
      .and(
        expect(
          TrieHashing[Sha256].valueOf(ValueCommitment.source(v).fold(e => throw ProofFixture.Failure(e), identity)) == TrieHashing[Sha256]
            .value(buffered),
          s"$name: a trie value"
        )
      )
  }

  private val cases: List[(String, CanonicalValue)] = List(
    "empty bytes"   -> CBytes(ByteVector.empty),
    "bytes"         -> CBytes(ByteVector.fill(70000)(9)),
    "text"          -> CanonicalValue.text("a" * 70000).fold(e => throw ProofFixture.Failure(e), identity),
    "bytes as cbor" -> CanonicalValue.text("aa").fold(e => throw ProofFixture.Failure(e), identity),
    "null"          -> CNull,
    "empty map"     -> EmptyMap
  )

  cases.foreach { case (name, v) => pureTest(s"an absorbed commitment hashes as the kept one: $name")(same(name, v)) }

  test("an absorbed commitment hashes as the kept one for generated values") {
    forall(CanonicalGens.value(4))(v => same(v.toString.take(60), v))
  }
}
