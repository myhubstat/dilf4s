package xyz.kd5ujc.accumulators.merkle

import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalWire, DecodeFailure, WireProjection}
import xyz.kd5ujc.core.hash.HashError

import scodec.bits.ByteVector

export xyz.kd5ujc.models.proofs_errors.{MerkleErrorKind, MerkleHead, MerklePosition}

import xyz.kd5ujc.models.{proofs_errors => wire}

/**
 * Why a Merkle proof failed. The kinds, in order, and the wire fields are `shared/schemas/proofs-errors.cddl`'s; the
 * payloads are native: roots as their bytes, reasons as closed cases, and decoder and hash refusals as their typed
 * causes. `InvalidProof` and `RootMismatch` are a well-formed proof that proves something else. A claimed leaf heavier
 * than `ProofInput.MaxProofWeight` is `TooLarge`, refused before it is hashed.
 */
enum MerkleError {
  case IndexOutOfRange(index: MerklePosition, size: MerklePosition)
  case InvalidSizes(oldSize: MerklePosition, newSize: MerklePosition)
  case InvalidProof(reason: MerkleError.ProofReason)
  case RootMismatch(expected: ByteVector, computed: ByteVector)
  case Encoding(reason: MerkleError.EncodingReason)
  case TooLarge(limit: Long)

  def kind: MerkleErrorKind = this match {
    case IndexOutOfRange(_, _) => MerkleErrorKind.IndexOutOfRange
    case InvalidSizes(_, _)    => MerkleErrorKind.InvalidSizes
    case InvalidProof(_)       => MerkleErrorKind.InvalidProof
    case RootMismatch(_, _)    => MerkleErrorKind.RootMismatch
    case Encoding(_)           => MerkleErrorKind.Encoding
    case TooLarge(_)           => MerkleErrorKind.TooLarge
  }

  /** A diagnostic for presentation boundaries only. */
  def message: String = this match {
    case IndexOutOfRange(index, size)     => s"index $index is outside a tree of size $size"
    case InvalidSizes(oldSize, newSize)   => s"old size $oldSize is outside 0..$newSize"
    case InvalidProof(reason)             => reason.message
    case RootMismatch(expected, computed) => s"the proof's root is ${computed.toHex}, not ${expected.toHex}"
    case Encoding(reason)                 => reason.message
    case TooLarge(limit)                  => s"over the weight limit $limit"
  }
}

object MerkleError {

  /**
   * A mismatch holding detached, digest-width copies of both roots: a digest can be a view of a larger caller buffer,
   * and a refusal must not keep it reachable (docs/specs/conformance.md §8).
   */
  def rootMismatch(expected: ByteVector, computed: ByteVector): MerkleError = RootMismatch(expected.copy, computed.copy)

  /**
   * The wire views of the family and its typed reasons (proofs-errors.cddl). Each is one exhaustive match, so a native
   * case added here does not compile until it projects. A root is named by its hex, a negative head size by its sign and
   * bit length, and a decoder's refusal, the weight cap's included, as the `Value` it is on the wire.
   */
  given WireProjection[ProofForm, wire.MerkleProofForm] = {
    case ProofForm.Inclusion   => wire.MerkleProofForm.Inclusion
    case ProofForm.Consistency => wire.MerkleProofForm.Consistency
  }

  given WireProjection[ProofReason, wire.MerkleProofReason] = {
    case ProofReason.PathTooShort(proof) => wire.MerkleProofReason.PathTooShort(WireProjection[ProofForm, wire.MerkleProofForm].wire(proof))
    case ProofReason.PathTooLong(proof)  => wire.MerkleProofReason.PathTooLong(WireProjection[ProofForm, wire.MerkleProofForm].wire(proof))
    case ProofReason.EmptyOldTree        => wire.MerkleProofReason.EmptyOldTree
    case ProofReason.EqualSizes          => wire.MerkleProofReason.EqualSizes
    case ProofReason.EmptyPath           => wire.MerkleProofReason.EmptyPath
  }

  given WireProjection[DigestSubject, wire.MerkleDigestSubject] = {
    case DigestSubject.Path(index)       => wire.MerkleDigestSubject.Path(index.toLong)
    case DigestSubject.LeafHashes(index) => wire.MerkleDigestSubject.LeafHashes(index.toLong)
    case DigestSubject.LeafHash          => wire.MerkleDigestSubject.LeafHash
    case DigestSubject.Root              => wire.MerkleDigestSubject.Root
    case DigestSubject.OldRoot           => wire.MerkleDigestSubject.OldRoot
    case DigestSubject.NewRoot           => wire.MerkleDigestSubject.NewRoot
  }

  given WireProjection[EncodingReason, wire.MerkleEncodingReason] = {
    case EncodingReason.Canonical(cause) => wire.MerkleEncodingReason.Value(CanonicalWire.refusal(cause))
    case EncodingReason.Decode(cause)    => wire.MerkleEncodingReason.Value(CanonicalWire.decodeFailure.wire(cause))
    case EncodingReason.InvalidDigest(subject, cause) =>
      wire.MerkleEncodingReason.InvalidDigest(WireProjection[DigestSubject, wire.MerkleDigestSubject].wire(subject), cause)
    case EncodingReason.ProofWeight(limit)             => wire.MerkleEncodingReason.Value(CanonicalWire.overWeight(limit))
    case EncodingReason.HeadSize(head, negative, bits) => wire.MerkleEncodingReason.HeadSize(head, negative, bits)
  }

  given WireProjection[MerkleError, wire.MerkleError] = {
    case IndexOutOfRange(index, size)     => wire.MerkleError.IndexOutOfRange(index, size)
    case InvalidSizes(oldSize, newSize)   => wire.MerkleError.InvalidSizes(oldSize, newSize)
    case InvalidProof(reason)             => wire.MerkleError.InvalidProof(WireProjection[ProofReason, wire.MerkleProofReason].wire(reason))
    case RootMismatch(expected, computed) => wire.MerkleError.RootMismatch(expected.toHex, computed.toHex)
    case Encoding(reason) => wire.MerkleError.Encoding(WireProjection[EncodingReason, wire.MerkleEncodingReason].wire(reason))
    case TooLarge(limit)  => wire.MerkleError.TooLarge(limit)
  }

  /** Which proof a path belongs to. */
  enum ProofForm {
    case Inclusion, Consistency

    def label: String = this match {
      case Inclusion   => "the tree size"
      case Consistency => "the sizes"
    }
  }

  /** A path of the wrong length for its sizes, or an empty-tree case that does not hold (RFC 9162 §2.1). */
  enum ProofReason {
    case PathTooShort(proof: ProofForm)
    case PathTooLong(proof: ProofForm)

    /** A consistency proof from size 0 with a path, or an old root other than the empty tree's. */
    case EmptyOldTree

    /** A consistency proof between equal sizes with a path, or with different roots. */
    case EqualSizes

    /** A consistency proof between different sizes with no path. */
    case EmptyPath

    def message: String = this match {
      case PathTooShort(proof) => s"path is too short for ${proof.label}"
      case PathTooLong(proof)  => s"path is too long for ${proof.label}"
      case EmptyOldTree        => "size 0 needs an empty proof and the empty root"
      case EqualSizes          => "equal sizes need an empty proof and equal roots"
      case EmptyPath           => "empty consistency path"
    }
  }

  /** Which digest did not decode. */
  enum DigestSubject {

    /** A proof path's element, by its index. */
    case Path(index: Int)

    /** A caller's leaf hash, by its index in the list of leaves. */
    case LeafHashes(index: Int)

    /** The leaf hash an inclusion is checked for. */
    case LeafHash

    /** A trusted root; a tree head's root is its call's root (`merkle_verify`'s `Root`). */
    case Root, OldRoot, NewRoot

    def label: String = this match {
      case Path(index)       => s"path element $index"
      case LeafHashes(index) => s"leaf hash $index"
      case LeafHash          => "leaf hash"
      case Root              => "root"
      case OldRoot           => "old root"
      case NewRoot           => "new root"
    }
  }

  /** A proof or head whose encoding does not decode. */
  enum EncodingReason {

    /** A proof the generated codec cannot encode. */
    case Canonical(cause: CanonicalError)

    /** A proof the generated codec cannot decode. */
    case Decode(cause: DecodeFailure)

    /** A digest of the wrong length for the hash. */
    case InvalidDigest(subject: DigestSubject, cause: HashError)

    /** A proof heavier than `limit` (`ProofInput.MaxProofWeight`), refused before it is decoded. */
    case ProofWeight(limit: Long)

    /**
     * A tree head whose size is outside the tree-index range (0 to 2^63 - 1): not a tree size, named by its sign and the
     * bit length of its magnitude (conformance.md §8), never by its digits.
     */
    case HeadSize(head: MerkleHead, negative: Boolean, bits: Long)

    def message: String = this match {
      case Canonical(cause)              => s"the proof does not encode: $cause"
      case Decode(cause)                 => cause.message
      case InvalidDigest(subject, cause) => s"${subject.label}: $cause"
      case ProofWeight(limit)            => s"the input weighs over $limit"
      case HeadSize(head, _, bits)       => s"${head.wire}.size of $bits bits is not a tree size"
    }
  }
}
