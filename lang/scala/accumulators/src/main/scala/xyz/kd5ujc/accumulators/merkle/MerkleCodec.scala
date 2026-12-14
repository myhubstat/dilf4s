package xyz.kd5ujc.accumulators.merkle

import cats.syntax.all._

import xyz.kd5ujc.accumulators.{ProofInput, ValueCommitment}
import xyz.kd5ujc.core.canonical.{Canonical, CanonicalError, CanonicalValue, Cbor, Codec, DecodeFailure, MagnitudeBits}
import xyz.kd5ujc.core.hash.{Digest, Hasher}
import xyz.kd5ujc.models.merkle.{MerkleConsistency, MerkleInclusion}

import scodec.bits.ByteVector

/**
 * Canonical encodings of Merkle proofs: the generated codecs of shared/schemas/merkle.cddl fix the shape; this adds
 * what the schema cannot state (digest lengths for `H`, `index < size`, `old <= new`).
 */
object MerkleCodec {

  private def decoding(e:        DecodeFailure): MerkleError = MerkleError.Encoding(MerkleError.EncodingReason.Decode(e))
  private def proofWeight(limit: Long): MerkleError = MerkleError.Encoding(MerkleError.EncodingReason.ProofWeight(limit))

  /**
   * An encoder's refusal: past its weight budget (the default, `ProofInput.MaxProofWeight`) is `TooLarge` with the
   * budget as applied; outside the schema is `Encoding`, keeping the codec's refusal.
   */
  private def unencodable(e: Codec.Refusal): MerkleError = e match {
    case c: CanonicalError => MerkleError.Encoding(MerkleError.EncodingReason.Canonical(c))
    case t: Cbor.TooLarge  => MerkleError.TooLarge(t.limit.toLong)
  }

  /** `d` as a digest of `H`, or `Encoding` naming `subject` and retaining the length refusal. */
  private def digest[H: Hasher](subject: MerkleError.DigestSubject)(d: ByteVector): Either[MerkleError, Digest[H]] =
    Digest.fromBytes[H](d).leftMap(e => MerkleError.Encoding(MerkleError.EncodingReason.InvalidDigest(subject, e)))

  /** Each of `ds` as a digest of `H`, stopping at the first that is not, named by `subject` of its index. */
  private def digests[H: Hasher](subject: Int => MerkleError.DigestSubject)(
    ds: Vector[ByteVector]
  ): Either[MerkleError, Vector[Digest[H]]] =
    ds.foldLeftM(Vector.empty[Digest[H]])((done, d) => digest[H](subject(done.size))(d).map(done :+ _))

  /**
   * `Right` if a proof's record with an empty path (`shell`, encoded) and `path`'s digests (each a byte string of the
   * hash's width: one node and its bytes) weigh no more than the encoding budget, else the refusal encoding the whole
   * proof would give (`TooLarge` with [[Codec.DefaultEncodingWeight]]): checked before any digest is mapped for the
   * record, as Rust's `path_fits` checks it.
   */
  private def pathFits[H](shell: Either[Codec.Refusal, CanonicalValue], path: Vector[Digest[H]]): Either[Codec.Refusal, Unit] =
    shell.flatMap { s =>
      val digest = path.headOption.fold(0L)(d => 1L + d.bytes.size)
      Either.cond(
        s.weight + path.size.toLong * digest <= Codec.DefaultEncodingWeight,
        (),
        Cbor.TooLarge(Codec.DefaultEncodingWeight.toInt)
      )
    }

  private def inclusionValue[H](p: InclusionProof[H]): Either[Codec.Refusal, CanonicalValue] = {
    def record(path: Vector[ByteVector]) = MerkleInclusion(p.index, p.size, path)
    pathFits(MerkleInclusion.codec.encode(record(Vector.empty)), p.path) >> MerkleInclusion.codec.encode(record(p.path.map(_.bytes)))
  }

  private def consistencyValue[H](p: ConsistencyProof[H]): Either[Codec.Refusal, CanonicalValue] = {
    def record(path: Vector[ByteVector]) = MerkleConsistency(p.oldSize, p.newSize, path)
    pathFits(MerkleConsistency.codec.encode(record(Vector.empty)), p.path) >>
    MerkleConsistency.codec.encode(record(p.path.map(_.bytes)))
  }

  def encodeInclusion[H](p: InclusionProof[H]): Either[MerkleError, CanonicalValue] = inclusionValue(p).leftMap(unencodable)

  def encodeConsistency[H](p: ConsistencyProof[H]): Either[MerkleError, CanonicalValue] = consistencyValue(p).leftMap(unencodable)

  /** A proof heavier than `ProofInput.MaxProofWeight` is `Encoding`, refused before it is decoded. */
  def decodeInclusion[H: Hasher](v: CanonicalValue): Either[MerkleError, InclusionProof[H]] =
    for {
      _     <- ProofInput.bounded(v)(proofWeight)
      w     <- MerkleInclusion.codec.decoder.decode(v).leftMap(decoding)
      path  <- digests[H](MerkleError.DigestSubject.Path(_))(w.path)
      proof <- InclusionProof.from(w.index, w.size, path)
    } yield proof

  /** A proof heavier than `ProofInput.MaxProofWeight` is `Encoding`, refused before it is decoded. */
  def decodeConsistency[H: Hasher](v: CanonicalValue): Either[MerkleError, ConsistencyProof[H]] =
    for {
      _     <- ProofInput.bounded(v)(proofWeight)
      w     <- MerkleConsistency.codec.decoder.decode(v).leftMap(decoding)
      path  <- digests[H](MerkleError.DigestSubject.Path(_))(w.path)
      proof <- ConsistencyProof.from(w.old, w.`new`, path)
    } yield proof

  /** The subject a head's root is refused as: `merkle_verify`'s head's is the call's root, a consistency's the old and new. */
  def headRoot(which: MerkleHead): MerkleError.DigestSubject =
    which match {
      case MerkleHead.Head    => MerkleError.DigestSubject.Root
      case MerkleHead.OldHead => MerkleError.DigestSubject.OldRoot
      case MerkleHead.NewHead => MerkleError.DigestSubject.NewRoot
    }

  /**
   * A caller's trusted tree head (docs/specs/jlvm.md §6), checked whole before the next argument (conformance.md,
   * "Decoding order"): its root a digest of `H` (`Encoding`, naming the head's root), then its size in the tree-index
   * range, 0 to 2^63 - 1 (`Encoding` `HeadSize`, by its sign and the bit length of its magnitude).
   */
  def head[H: Hasher](which: MerkleHead)(root: ByteVector, size: BigInt): Either[MerkleError, (Digest[H], Long)] =
    for {
      r <- digest[H](headRoot(which))(root)
      n <- Either.cond(
        size.signum >= 0 && size.isValidLong,
        size.toLong,
        MerkleError.Encoding(MerkleError.EncodingReason.HeadSize(which, size.signum < 0, MagnitudeBits.of(size).toLong))
      )
    } yield (r, n)

  /** A check's outcome as a verdict: a well-formed proof of something else (`InvalidProof`, `RootMismatch`) is `false`. */
  private def verdict(r: Either[MerkleError, Unit]): Either[MerkleError, Boolean] =
    r match {
      case Right(())                                                          => true.asRight
      case Left(MerkleError.InvalidProof(_) | MerkleError.RootMismatch(_, _)) => false.asRight
      case Left(other)                                                        => other.asLeft
    }

  /**
   * `merkle_verify [head, leaf, proof]` under `M` (docs/specs/jlvm.md §6): whether `leaf`, committed by `commit(v)`, is
   * at the proof's index of the tree `(root, size)`. The head is checked first ([[head]]); the leaf is a claim: heavier
   * than `ProofInput.MaxProofWeight` it is `TooLarge`, before the proof is decoded. A proof of another size or root is
   * `false`; a malformed one an error.
   */
  def verifyLeaf[H](root: ByteVector, size: BigInt, leaf: CanonicalValue, proof: CanonicalValue)(
    implicit H: Hasher[H],
    M:          MerkleHashing[H]
  ): Either[MerkleError, Boolean] =
    for {
      hd <- head[H](MerkleHead.Head)(root, size)
      _  <- ProofInput.claimed(List(leaf))(MerkleError.TooLarge(_))
      p  <- decodeInclusion[H](proof)
      c  <- ValueCommitment.source(leaf).leftMap(e => MerkleError.TooLarge(e.limit))
      v  <- if (p.size != hd._2) false.asRight else verdict(MerkleVerifier.inclusion(hd._1, M.leafOf(c), p))
    } yield v

  /** [[verifyLeaf]] for a head already typed: a digest of `H` and a size, which is refused only past the tree-index range. */
  def verifyLeaf[H](root: Digest[H], size: Long, leaf: CanonicalValue, proof: CanonicalValue)(
    implicit H: Hasher[H],
    M:          MerkleHashing[H]
  ): Either[MerkleError, Boolean] = verifyLeaf[H](root.bytes, BigInt(size), leaf, proof)

  /**
   * `merkle_consistency_verify [oldHead, newHead, proof]` under `M` (docs/specs/jlvm.md §6): whether the tree of the new
   * head extends the tree of the old one. Each head is checked whole, the old one first ([[head]]), before the proof is
   * decoded. A proof of other sizes than the heads', or of another root, is `false`; a malformed one an error.
   */
  def verifyConsistency[H](oldRoot: ByteVector, oldSize: BigInt, newRoot: ByteVector, newSize: BigInt, proof: CanonicalValue)(
    implicit H: Hasher[H],
    M:          MerkleHashing[H]
  ): Either[MerkleError, Boolean] =
    for {
      o <- head[H](MerkleHead.OldHead)(oldRoot, oldSize)
      n <- head[H](MerkleHead.NewHead)(newRoot, newSize)
      p <- decodeConsistency[H](proof)
      v <- if (p.oldSize != o._2 || p.newSize != n._2) false.asRight else verdict(MerkleVerifier.consistency(o._1, n._1, p))
    } yield v

  implicit def inclusionCanonical[H]: Canonical[InclusionProof[H]] =
    Canonical.instance(inclusionValue)

  implicit def consistencyCanonical[H]: Canonical[ConsistencyProof[H]] =
    Canonical.instance(consistencyValue)
}
