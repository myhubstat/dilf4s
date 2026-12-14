package xyz.kd5ujc.accumulators.merkle

import xyz.kd5ujc.accumulators.{ProofFixture, ProofInput, ValueCommitment}
import xyz.kd5ujc.core.canonical.{BuiltValues, CanonicalValue}
import xyz.kd5ujc.core.hash.Sha256

import weaver.SimpleIOSuite

/**
 * `MerkleCodec.verifyLeaf`, the SDK form of `merkle_verify`, checks in the order every SDK does
 * (docs/specs/conformance.md §5): the head, then the claim, then the proof.
 */
object MerkleVerifyLeafSuite extends SimpleIOSuite {

  implicit private val M: MerkleHashing[Sha256] = MerkleHashing.tagged[Sha256]

  private val leaf = CanonicalValue.CInt(1)
  private val tree =
    MerkleTree.fromLeafHashes[Sha256](List(M.leafOf(ValueCommitment.source(leaf).fold(e => throw ProofFixture.Failure(e), identity))))
  private val proof = ProofFixture.get(tree.inclusionProof(0L).flatMap(MerkleCodec.encodeInclusion(_)))
  private val heavy = ProofFixture.get(BuiltValues.build(BuiltValues.ofWeight(ProofInput.MaxProofWeight + 1)))

  pureTest("a head with a size outside the tree-index range is malformed, before the claim is weighed; a claim over the cap is TooLarge") {
    def verify(size: BigInt, claim: CanonicalValue) = MerkleCodec.verifyLeaf[Sha256](tree.root.bytes, size, claim, proof)
    def headSize(negative: Boolean, bits: Long) =
      Left(MerkleError.Encoding(MerkleError.EncodingReason.HeadSize(MerkleHead.Head, negative, bits)))
    val twoTo63 = BigInt(1) << 63
    expect
      .same(headSize(true, 1L), verify(-1, leaf))
      .and(expect.same(headSize(true, 1L), verify(-1, heavy)))
      .and(expect.same(headSize(false, 64L), verify(twoTo63, heavy)))
      .and(expect.same(headSize(true, 64L), verify(-twoTo63, leaf)))
      .and(expect.same(headSize(false, 65L), verify(twoTo63 * 2, leaf)))
      .and(expect.same(Right(false), verify(twoTo63 - 1, leaf)))
      .and(expect.same(Left(MerkleError.TooLarge(ProofInput.MaxProofWeight)), verify(1, heavy)))
      .and(expect.same(Right(true), verify(1, leaf)))
  }

  pureTest("a consistency's heads are checked whole and in order, the old head first, before the proof is decoded") {
    val two = MerkleTree.fromLeafHashes[Sha256](
      List(leaf, CanonicalValue.CInt(2)).map(v => M.leafOf(ValueCommitment.source(v).fold(e => throw ProofFixture.Failure(e), identity)))
    )
    val c = ProofFixture.get(two.consistencyProof(1L).flatMap(MerkleCodec.encodeConsistency(_)))
    def verify(oldRoot: scodec.bits.ByteVector, oldSize: BigInt, newRoot: scodec.bits.ByteVector, newSize: BigInt) =
      MerkleCodec.verifyConsistency[Sha256](oldRoot, oldSize, newRoot, newSize, c)
    val (o, n) = (tree.root.bytes, two.root.bytes)
    def headSize(head: MerkleHead, negative: Boolean, bits: Long) =
      Left(MerkleError.Encoding(MerkleError.EncodingReason.HeadSize(head, negative, bits)))
    expect
      .same(Right(true), verify(o, 1, n, 2))
      .and(expect.same(Right(false), verify(o, 1, n, 3)))
      .and(expect.same(Right(false), verify(n, 1, n, 2)))
      .and(expect.same(headSize(MerkleHead.OldHead, false, 64L), verify(o, BigInt(1) << 63, n.take(31), 2)))
      .and(expect.same(headSize(MerkleHead.NewHead, true, 1L), verify(o, 1, n, -1)))
      .and(
        expect.same(
          Left(
            MerkleError.Encoding(
              MerkleError.EncodingReason.InvalidDigest(
                MerkleError.DigestSubject.OldRoot,
                xyz.kd5ujc.core.hash.HashError.InvalidLength(xyz.kd5ujc.core.hash.Hasher[Sha256].algorithm, 32L, 31L)
              )
            )
          ),
          verify(o.take(31), -1, n, 2)
        )
      )
  }
}
