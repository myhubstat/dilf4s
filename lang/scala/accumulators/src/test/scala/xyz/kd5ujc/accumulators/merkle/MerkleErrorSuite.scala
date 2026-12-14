package xyz.kd5ujc.accumulators.merkle

import xyz.kd5ujc.accumulators.{ProofFixture, ProofInput}
import xyz.kd5ujc.core.canonical.{BuiltValues, CanonicalError, CanonicalErrorKind}
import xyz.kd5ujc.core.hash.{Digest, HashError, Hasher, Sha256}
import xyz.kd5ujc.models.merkle.{MerkleConsistency, MerkleInclusion}

import scodec.bits.ByteVector
import weaver.FunSuite

/** Each Merkle refusal is its exact case, with its typed reason, its roots' bytes and its retained cause. */
object MerkleErrorSuite extends FunSuite {
  import MerkleError.{DigestSubject, EncodingReason, ProofForm, ProofReason}

  implicit private val M: MerkleHashing[Sha256] = MerkleHashing.tagged[Sha256]
  private val H = Hasher[Sha256]
  private def leaf(i: Int) = M.leaf(ByteVector.fromInt(i))
  private val tree = MerkleTree.fromLeafHashes[Sha256]((0 until 5).map(leaf).toList)
  private val short = HashError.InvalidLength(H.algorithm, 32L, 31L)

  test("verification names the path's fault and both roots' bytes") {
    val proof = ProofFixture.get(tree.inclusionProof(2L))
    val other = leaf(9)
    val computed = MerkleVerifier.inclusion(other, leaf(2), proof).left.toOption.collect { case MerkleError.RootMismatch(_, c) => c }
    expect
      .same(Left(MerkleError.RootMismatch(other.bytes, tree.root.bytes)), MerkleVerifier.inclusion(other, leaf(2), proof))
      .and(expect.same(Some(tree.root.bytes), computed))
      .and(
        expect.same(
          Left(MerkleError.InvalidProof(ProofReason.PathTooLong(ProofForm.Inclusion))),
          MerkleVerifier.inclusion(tree.root, leaf(2), proof.copy(path = proof.path ++ proof.path))
        )
      )
      .and(
        expect.same(
          Left(MerkleError.InvalidProof(ProofReason.PathTooShort(ProofForm.Inclusion))),
          MerkleVerifier.inclusion(tree.root, leaf(2), proof.copy(path = proof.path.take(1)))
        )
      )
  }

  test("a mismatch holds a detached copy of the trusted root, never a view of the caller's buffer") {
    val proof = ProofFixture.get(tree.inclusionProof(2L))
    val buffer = Array.fill[Byte](1 << 16)(7)
    val trusted = ProofFixture.get(Digest.fromBytes[Sha256](ByteVector.view(buffer).slice(1024L, 1056L)))
    val refused = MerkleVerifier.inclusion(trusted, leaf(2), proof)
    // the caller reuses its buffer after the refusal: the refusal must not change with it
    buffer.update(1024, 8.toByte)
    expect.same(Left(MerkleError.RootMismatch(ByteVector.fill(32)(7), tree.root.bytes)), refused)
  }

  test("consistency refusals name the empty and equal-size cases, the path, and the mismatched root") {
    val small = MerkleTree.fromLeafHashes[Sha256]((0 until 3).map(leaf).toList)
    val proof = ProofFixture.get(tree.consistencyProof(3L))
    val forked = MerkleTree.fromLeafHashes[Sha256](List(leaf(7), leaf(1), leaf(2)))
    val fromEmpty = ProofFixture.get(tree.consistencyProof(0L))
    val equal = ProofFixture.get(tree.consistencyProof(5L))
    expect
      .same(Right(()), MerkleVerifier.consistency(small.root, tree.root, proof))
      .and(
        expect.same(
          Left(MerkleError.InvalidProof(ProofReason.EmptyOldTree)),
          MerkleVerifier.consistency(small.root, tree.root, fromEmpty)
        )
      )
      .and(expect.same(Left(MerkleError.InvalidProof(ProofReason.EqualSizes)), MerkleVerifier.consistency(small.root, tree.root, equal)))
      .and(
        expect.same(
          Left(MerkleError.InvalidProof(ProofReason.EmptyPath)),
          MerkleVerifier.consistency(small.root, tree.root, proof.copy(path = Vector.empty))
        )
      )
      .and(
        expect.same(
          Left(MerkleError.InvalidProof(ProofReason.PathTooLong(ProofForm.Consistency))),
          MerkleVerifier.consistency(small.root, tree.root, proof.copy(path = proof.path ++ proof.path))
        )
      )
      .and(
        expect.same(
          Left(MerkleError.RootMismatch(forked.root.bytes, small.root.bytes)),
          MerkleVerifier.consistency(forked.root, tree.root, proof)
        )
      )
      .and(
        expect.same(
          Left(MerkleError.InvalidProof(ProofReason.PathTooShort(ProofForm.Consistency))),
          MerkleVerifier.consistency(small.root, tree.root, proof.copy(path = proof.path.take(1)))
        )
      )
      .and(
        expect.same(
          Left(MerkleError.RootMismatch(forked.root.bytes, tree.root.bytes)),
          MerkleVerifier.consistency(small.root, forked.root, proof)
        )
      )
  }

  test("decoding retains the digest refusal by its path index, and refuses a heavy input by the limit") {
    val bad = ProofFixture.get(MerkleInclusion.codec.encode(MerkleInclusion(0L, 2L, Vector(ByteVector.fill(31)(1)))))
    val badConsistency =
      ProofFixture.get(MerkleConsistency.codec.encode(MerkleConsistency(1L, 3L, Vector(ByteVector.fill(32)(1), ByteVector.fill(31)(1)))))
    val heavy = ProofFixture.get(BuiltValues.build(BuiltValues.ofWeight(ProofInput.MaxProofWeight + 1)))
    expect
      .same(
        Left(MerkleError.Encoding(EncodingReason.InvalidDigest(DigestSubject.Path(0), short))),
        MerkleCodec.decodeInclusion[Sha256](bad)
      )
      .and(
        expect.same(
          Left(MerkleError.Encoding(EncodingReason.InvalidDigest(DigestSubject.Path(1), short))),
          MerkleCodec.decodeConsistency[Sha256](badConsistency)
        )
      )
      .and(
        expect.same(
          Left(MerkleError.Encoding(EncodingReason.ProofWeight(ProofInput.MaxProofWeight))),
          MerkleCodec.decodeInclusion[Sha256](heavy)
        )
      )
      .and(
        expect.same(
          Left(MerkleError.Encoding(EncodingReason.ProofWeight(ProofInput.MaxProofWeight))),
          MerkleCodec.decodeConsistency[Sha256](heavy)
        )
      )
      .and(
        expect.same(
          Left(MerkleError.IndexOutOfRange(2, 2)),
          MerkleCodec.decodeInclusion[Sha256](ProofFixture.get(MerkleInclusion.codec.encode(MerkleInclusion(2L, 2L, Vector.empty))))
        )
      )
  }

  test("encoding retains the schema's canonical refusal, exactly as the canonical instance gives it") {
    // the canonical refusal's own payload is pinned by MerkleCanonicalErrorSuite; here, that it is kept whole
    val inclusion = InclusionProof[Sha256](-1, 1, Vector.empty)
    val consistency = ConsistencyProof[Sha256](0, -1, Vector.empty)
    val inclusionCause = MerkleCodec.inclusionCanonical[Sha256].canonical(inclusion).swap.toOption.collect { case c: CanonicalError => c }
    val consistencyCause =
      MerkleCodec.consistencyCanonical[Sha256].canonical(consistency).swap.toOption.collect { case c: CanonicalError => c }
    expect(inclusionCause.exists(_.kind == CanonicalErrorKind.TypeMismatch), "a negative index is a schema refusal")
      .and(expect(consistencyCause.exists(_.kind == CanonicalErrorKind.TypeMismatch), "a negative size is a schema refusal"))
      .and(
        expect.same(
          inclusionCause.map(c => MerkleError.Encoding(EncodingReason.Canonical(c))),
          MerkleCodec.encodeInclusion(inclusion).swap.toOption
        )
      )
      .and(
        expect.same(
          consistencyCause.map(c => MerkleError.Encoding(EncodingReason.Canonical(c))),
          MerkleCodec.encodeConsistency(consistency).swap.toOption
        )
      )
  }

  test("diagnostics render the typed reasons at the boundary") {
    expect
      .same(
        "path element 3: InvalidLength(SHA-256,32,31)",
        MerkleError.Encoding(EncodingReason.InvalidDigest(DigestSubject.Path(3), short)).message
      )
      .and(expect.same("path is too long for the sizes", MerkleError.InvalidProof(ProofReason.PathTooLong(ProofForm.Consistency)).message))
      .and(expect.same("the proof's root is 02, not 01", MerkleError.RootMismatch(ByteVector(1), ByteVector(2)).message))
      .and(
        expect
          .same("head.size of 1 bits is not a tree size", MerkleError.Encoding(EncodingReason.HeadSize(MerkleHead.Head, true, 1L)).message)
      )
  }
}
