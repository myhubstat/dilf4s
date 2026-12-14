package xyz.kd5ujc.accumulators.merkle

import cats.syntax.all._

import xyz.kd5ujc.core.canonical.{CanonicalError, Codec, IntegerBound, SchemaReason}
import xyz.kd5ujc.core.hash.{Digest, Sha256}
import xyz.kd5ujc.test.fixture

import scodec.bits.ByteVector
import weaver.FunSuite

object MerkleCanonicalErrorSuite extends FunSuite {
  test("canonical proof encoders retain the schema refusal without a Merkle text round-trip") {
    val expected = Left(
      CanonicalError.TypeMismatch(
        SchemaReason.IntegerRange(true, 1, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(BigInt(Long.MaxValue))))
      )
    )
    expect
      .same(expected, MerkleCodec.inclusionCanonical[Sha256].canonical(InclusionProof[Sha256](-1, 1, Vector.empty)))
      .and(expect.same(expected, MerkleCodec.inclusionCanonical[Sha256].canonical(InclusionProof[Sha256](0, -1, Vector.empty))))
      .and(expect.same(expected, MerkleCodec.consistencyCanonical[Sha256].canonical(ConsistencyProof[Sha256](-1, 1, Vector.empty))))
      .and(expect.same(expected, MerkleCodec.consistencyCanonical[Sha256].canonical(ConsistencyProof[Sha256](0, -1, Vector.empty))))
  }

  test("a proof's encoding is refused past the budget by its whole weight, the record's with its path") {
    // as Rust's a_proof_is_refused_past_the_budget_by_its_whole_weight: the longest path that fits encodes, one more is
    // TooLarge with the budget, the default (canonical-encoding.md section 2)
    val budget = Codec.DefaultEncodingWeight
    val digest = Digest.fromBytes[Sha256](ByteVector.fill(32)(1)).fixture
    val over = Left(MerkleError.TooLarge(budget))
    val inclusion: Int => Either[MerkleError, Long] =
      n => MerkleCodec.encodeInclusion(InclusionProof[Sha256](0, 1, Vector.fill(n)(digest))).map(_.weight)
    val consistency: Int => Either[MerkleError, Long] =
      n => MerkleCodec.encodeConsistency(ConsistencyProof[Sha256](1, 2, Vector.fill(n)(digest))).map(_.weight)
    val shells = expect.same(Right(20L), inclusion(0)).and(expect.same(Right(17L), consistency(0)))
    List(inclusion -> 20L, consistency -> 17L).foldMap {
      case (weigh, shell) =>
        val longest = ((budget - shell) / 33).toInt
        expect
          .same(508399, longest)
          .and(expect.same(Right(shell + 33L * longest), weigh(longest)))
          .and(expect.same(over, weigh(longest + 1)))
    }
      .and(shells)
      // the path alone fits: 508,400 digests weigh 16,777,201 with their array, the inclusion proof 16,777,220
      .and(expect.same(over, inclusion(508400)))
  }
}
