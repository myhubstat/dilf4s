package xyz.kd5ujc.dilf4s.internal

import cats.syntax.all._

import scala.jdk.CollectionConverters._
import scala.jdk.OptionConverters._

import xyz.kd5ujc.accumulators.ValueCommitment
import xyz.kd5ujc.accumulators.merkle._
import xyz.kd5ujc.accumulators.poseidon.{PoseidonMerkleError, PoseidonMerkleProof, PoseidonMerkleTree}
import xyz.kd5ujc.accumulators.trie.{KeyMode, Trie, TrieError, TrieHashing, TrieProofs}
import xyz.kd5ujc.accumulators.versioned._
import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.hash.{Digest, Fr, Hasher, Poseidon}
import xyz.kd5ujc.crypto.zk.{Bn254Engine, Sp1Groth16}
import xyz.kd5ujc.dilf4s.Hashing.Algorithm
import xyz.kd5ujc.dilf4s.error.{
  Groth16Error => JGroth16Error,
  MerkleError => JMerkleError,
  PoseidonError => JPoseidonError,
  PoseidonMerkleError => JPoseidonMerkleError,
  StateKeyError => JStateKeyError,
  TrieError => JTrieError,
  VersionedTrieError => JVersionedTrieError,
  ZkError => JZkError,
  _
}
import xyz.kd5ujc.dilf4s.{Result, Verified}

import scodec.bits.ByteVector

/**
 * The proof verifiers for the Java API: Merkle trees (dilf4s's tagged hashing and RFC 6962), binary Patricia tries,
 * versioned tries with `Long` versions, Poseidon and its Merkle tree, BN254 and SP1's Groth16 wrapper. BN254 runs on the
 * reference's pure engine: the native one (gnark) is loaded only in an effect (`Bn254Engine.gnark[F]`).
 */
object Proofs {

  private def bv(a: Array[Byte]): ByteVector = ByteVector(a)

  private def merkle[A](e: Either[MerkleError, A]): Result[A, JMerkleError] = Values.result(e.left.map(Errors.merkleError))
  private def trie[A](e:   Either[TrieError, A]): Result[A, JTrieError] = Values.result(e.left.map(Errors.trieError))

  private def trieDigest(subject: TrieError.DigestSubject)(e: xyz.kd5ujc.core.hash.HashError): TrieError =
    TrieError.Encoding(TrieError.EncodingReason.InvalidDigest(subject, e))

  private def hashing[H](tagged: Boolean)(using Hasher[H]): MerkleHashing[H] =
    if (tagged) MerkleHashing.tagged[H] else MerkleHashing.rfc6962[H]

  /**
   * `f` of each element with its index, in order, stopping at the first refusal: nothing past it is read, indexed or
   * copied, so a refusal of an early element costs nothing for the rest of a caller's list.
   */
  private def indexed[A, E, B](as: java.util.List[A])(f: (A, Int) => Either[E, B]): Either[E, Vector[B]] =
    as.asScala.to(LazyList).foldLeftM(Vector.empty[B])((done, a) => f(a, done.size).map(done :+ _))

  /**
   * A trusted root for a verifier that checks its width itself, before its other arguments: copied only at the
   * digest's width. A root of any other width is passed as a view, which the verifier only measures before refusing it.
   */
  private def rootBytes[H](root: Array[Byte])(using h: Hasher[H]): ByteVector =
    if (root.length.toLong == h.outputSize) bv(root) else ByteVector.view(root)

  /** `d` as a digest of `H`: its length is checked on a view, so a refused array is never copied. */
  private def digestOf[H](d: Array[Byte])(using h: Hasher[H]): Either[xyz.kd5ujc.core.hash.HashError, Digest[H]] =
    Digest.fromBytes[H](ByteVector.view(d)).flatMap(_ => Digest.fromBytes[H](bv(d)))

  /** Each array as a digest, failing at the first refused one, which is named by `subject` of its index. */
  private def digests[H](subject: Int => MerkleError.DigestSubject)(ds: java.util.List[Array[Byte]])(
    using h: Hasher[H]
  ): Either[MerkleError, Vector[Digest[H]]] =
    indexed(ds)((d, i) => digest[H](d, subject(i)))

  private def digest[H](d: Array[Byte], subject: MerkleError.DigestSubject)(using h: Hasher[H]): Either[MerkleError, Digest[H]] =
    digestOf[H](d).leftMap(e => MerkleError.Encoding(MerkleError.EncodingReason.InvalidDigest(subject, e)))

  // ---- fixed-cost checks a Java call runs before it reads an element of a caller's collection (cheapest first): each
  // is the reference's own check, on sizes and fixed-width inputs alone

  /** `MerkleTree.inclusionProof`'s range check, on the leaf count alone: before a leaf hash is read or hashed. */
  def inclusionIndexFits(size: Int, index: Long): Result[java.lang.Boolean, JMerkleError] =
    merkle(Either.cond(index >= 0 && index < size, java.lang.Boolean.TRUE, MerkleError.IndexOutOfRange(index, size.toLong)))

  /** `MerkleTree.consistencyProof`'s range check, on the leaf count alone: before a leaf hash is read or hashed. */
  def consistencySizeFits(size: Int, oldSize: Long): Result[java.lang.Boolean, JMerkleError] =
    merkle(Either.cond(oldSize >= 0 && oldSize <= size, java.lang.Boolean.TRUE, MerkleError.InvalidSizes(oldSize, size.toLong)))

  /**
   * An inclusion verifier's root and leaf hash, each a digest of `a`'s width, then the proof's index within its size
   * (`MerkleVerifier.inclusion`'s first check): before the proof's path is read.
   */
  def inclusionShapeFits(
    a:        Algorithm,
    root:     Array[Byte],
    leafHash: Array[Byte],
    index:    Long,
    size:     Long
  ): Result[java.lang.Boolean, JMerkleError] = inclusionShapeFitsOf(Hashes.hasher(a), root, leafHash, index, size)

  private def inclusionShapeFitsOf[H](h: Hasher[H], root: Array[Byte], leafHash: Array[Byte], index: Long, size: Long) = {
    given Hasher[H] = h
    merkle(
      digest[H](root, MerkleError.DigestSubject.Root)
        .flatMap(_ => digest[H](leafHash, MerkleError.DigestSubject.LeafHash))
        .flatMap(_ => Either.cond(index >= 0 && index < size, java.lang.Boolean.TRUE, MerkleError.IndexOutOfRange(index, size)))
    )
  }

  /**
   * A consistency verifier's two roots, each a digest of `a`'s width, then the proof's old size within its new size
   * (`MerkleVerifier.consistency`'s first check): before the proof's path is read.
   */
  def consistencyShapeFits(
    a:       Algorithm,
    oldRoot: Array[Byte],
    newRoot: Array[Byte],
    oldSize: Long,
    newSize: Long
  ): Result[java.lang.Boolean, JMerkleError] = consistencyShapeFitsOf(Hashes.hasher(a), oldRoot, newRoot, oldSize, newSize)

  private def consistencyShapeFitsOf[H](h: Hasher[H], oldRoot: Array[Byte], newRoot: Array[Byte], oldSize: Long, newSize: Long) = {
    given Hasher[H] = h
    merkle(
      digest[H](oldRoot, MerkleError.DigestSubject.OldRoot)
        .flatMap(_ => digest[H](newRoot, MerkleError.DigestSubject.NewRoot))
        .flatMap(_ => Either.cond(oldSize >= 0 && oldSize <= newSize, java.lang.Boolean.TRUE, MerkleError.InvalidSizes(oldSize, newSize)))
    )
  }

  /** `PoseidonMerkleTree`'s depth checks, on the verifier's depth and the proof's sibling count alone. */
  def poseidonDepthFits(depth: Int, siblings: Int): Result[java.lang.Boolean, JPoseidonMerkleError] =
    poseidonTree(depthFits(depth, siblings).as(java.lang.Boolean.TRUE))

  /** `PoseidonMerkleTree.empty`'s depth check, on the depth alone: before an entry is read. */
  def poseidonTreeDepthFits(depth: Int): Result[java.lang.Boolean, JPoseidonMerkleError] =
    poseidonTree(treeDepthFits(depth))

  /** The depth check, then the tree's position check (`checkPosition`, in `0..2^depth`): before an entry is read. */
  def poseidonTreePositionFits(depth: Int, position: java.math.BigInteger): Result[java.lang.Boolean, JPoseidonMerkleError] =
    poseidonTree(
      treeDepthFits(depth).flatMap { _ =>
        val p = BigInt(position)
        Either
          .cond(p >= 0 && p < (BigInt(1) << depth), java.lang.Boolean.TRUE, PoseidonMerkleError.position(p, depth.toLong))
      }
    )

  private def treeDepthFits(depth: Int): Either[PoseidonMerkleError, java.lang.Boolean] =
    Either.cond(depth >= 1 && depth <= PoseidonMerkleTree.MaxDepth, java.lang.Boolean.TRUE, PoseidonMerkleError.depth(BigInt(depth)))

  /** `Poseidon.hash`'s arity check, on the input count alone: 1 to `Poseidon.MaxInputs` inputs. */
  def poseidonArityFits(count: Int): Result[java.lang.Boolean, JPoseidonError] =
    poseidon(
      Either.cond(
        count >= 1 && count <= Poseidon.MaxInputs,
        java.lang.Boolean.TRUE,
        xyz.kd5ujc.core.hash.PoseidonError.InputCount(count.toLong, Poseidon.MaxInputs.toLong)
      )
    )

  /** A versioned-trie verifier's version-key width and root, as `withVersions` checks them: before a claim is read. */
  def versionsFit(width: Int, a: Algorithm, root: Array[Byte]): Result[java.lang.Boolean, JVersionedTrieError] =
    versionsFitOf(Hashes.hasher(a), width, root)

  private def versionsFitOf[H](h: Hasher[H], width: Int, root: Array[Byte]) = {
    given Hasher[H] = h
    versioned(
      VersionKey
        .unsignedLong(width)
        .flatMap(_ =>
          digestOf[H](root).leftMap(e => VersionedTrieError.Malformed(MalformedReason.Digest(e, DigestSubject.Root)): VersionedTrieError)
        )
        .as(java.lang.Boolean.TRUE)
    )
  }

  // ---- Merkle trees (docs/specs/merkle.md)

  /** A dilf4s leaf's hash: the tagged hash of the value's commitment ([[ValueCommitment]]). */
  def merkleLeaf(a: Algorithm, v: CanonicalValue): Result[Array[Byte], EncodeError] = merkleLeafOf(Hashes.hasher(a), v)

  private def merkleLeafOf[H](h: Hasher[H], v: CanonicalValue): Result[Array[Byte], EncodeError] =
    Values.result(
      ValueCommitment.source(v).bimap(e => new EncodeError.TooLarge(e.limit), MerkleHashing.tagged[H](using h).leafOf(_).bytes.toArray)
    )

  /** A leaf's hash over its bytes as they are (`MerkleHashing.leaf`): the tagged leaf hash, or RFC 6962's `H(0x00 || leaf)`. */
  def bytesLeaf(tagged: Boolean, a: Algorithm, leaf: Array[Byte]): Array[Byte] = bytesLeafOf(Hashes.hasher(a), tagged, leaf)

  private def bytesLeafOf[H](h: Hasher[H], tagged: Boolean, leaf: Array[Byte]): Array[Byte] =
    hashing[H](tagged)(using h).leaf(bv(leaf)).bytes.toArray

  /** A Merkle producer's outcome ([[CallerRead.outcome]]): a null leaf hash as the family's `TypeMismatch`. */
  private def leafRead[A](e: Either[CallerRead[MerkleError], A]): Result[A, JMerkleError] =
    CallerRead.outcome(e)(Errors.merkleError, new JMerkleError.TypeMismatch(_))

  /**
   * The caller's leaf hashes, the list at `position`, as digests of `H`: each element read once, in order
   * ([[CallerRead.captured]]: the first null is `HostNull` of `BYTES` at its index, and nothing past it is read); then
   * every width, in order, on views of the arrays read; then each copied, so no array is copied and nothing is hashed
   * before every width passes.
   */
  private def leafDigests[H](position: Int, leafHashes: java.util.List[Array[Byte]])(
    using h: Hasher[H]
  ): Either[CallerRead[MerkleError], Vector[Digest[H]]] =
    for {
      arrays <- CallerRead.captured(leafHashes, HostType.BYTES, position)(Some(_))
      _ <- arrays.zipWithIndex.traverse_ {
        case (d, i) => CallerRead.refused(Digest.fromBytes[H](ByteVector.view(d)).leftMap(leafHashError(i, _)))
      }
      ds <- arrays.zipWithIndex.traverse { case (d, i) => CallerRead.refused(Digest.fromBytes[H](bv(d)).leftMap(leafHashError(i, _))) }
    } yield ds

  private def leafHashError(index: Int, e: xyz.kd5ujc.core.hash.HashError): MerkleError =
    MerkleError.Encoding(MerkleError.EncodingReason.InvalidDigest(MerkleError.DigestSubject.LeafHashes(index), e))

  /** The root of the caller's leaf hashes, the list at `position` ([[leafDigests]]: read once, measured, then copied). */
  def merkleRoot(tagged: Boolean, a: Algorithm, position: Int, leafHashes: java.util.List[Array[Byte]]): Result[Array[Byte], JMerkleError] =
    merkleRootOf(Hashes.hasher(a), tagged, position, leafHashes)

  private def merkleRootOf[H](h: Hasher[H], tagged: Boolean, position: Int, leafHashes: java.util.List[Array[Byte]]) = {
    given Hasher[H] = h
    given MerkleHashing[H] = hashing[H](tagged)
    leafRead(leafDigests[H](position, leafHashes).map(ds => MerkleTree.fromLeafHashes[H](ds).root.bytes.toArray))
  }

  private def inclusionOf[H](p: InclusionProof[H]): xyz.kd5ujc.dilf4s.Merkle.InclusionProof =
    new xyz.kd5ujc.dilf4s.Merkle.InclusionProof(p.index, p.size, p.path.map(_.bytes.toArray).asJava)

  private def consistencyOf[H](p: ConsistencyProof[H]): xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof =
    new xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof(p.oldSize, p.newSize, p.path.map(_.bytes.toArray).asJava)

  private def inclusion[H: Hasher](p: xyz.kd5ujc.dilf4s.Merkle.InclusionProof): Either[MerkleError, InclusionProof[H]] =
    digests[H](MerkleError.DigestSubject.Path(_))(p.path()).flatMap(InclusionProof.from(p.index(), p.size(), _))

  private def consistency[H: Hasher](p: xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof): Either[MerkleError, ConsistencyProof[H]] =
    digests[H](MerkleError.DigestSubject.Path(_))(p.path()).flatMap(ConsistencyProof.from(p.oldSize(), p.newSize(), _))

  /** The inclusion proof of leaf `index` of the caller's leaf hashes, the list at `position` ([[leafDigests]]). */
  def inclusionProof(
    tagged:     Boolean,
    a:          Algorithm,
    position:   Int,
    leafHashes: java.util.List[Array[Byte]],
    index:      Long
  ): Result[xyz.kd5ujc.dilf4s.Merkle.InclusionProof, JMerkleError] = inclusionProofOf(Hashes.hasher(a), tagged, position, leafHashes, index)

  private def inclusionProofOf[H](h: Hasher[H], tagged: Boolean, position: Int, leafHashes: java.util.List[Array[Byte]], index: Long) = {
    given Hasher[H] = h
    given MerkleHashing[H] = hashing[H](tagged)
    leafRead(
      leafDigests[H](position, leafHashes)
        .flatMap(ds => CallerRead.refused(MerkleTree.fromLeafHashes[H](ds).inclusionProof(index)))
        .map(inclusionOf)
    )
  }

  /** The consistency proof from the first `oldSize` of the caller's leaf hashes, the list at `position` ([[leafDigests]]). */
  def consistencyProof(
    tagged:     Boolean,
    a:          Algorithm,
    position:   Int,
    leafHashes: java.util.List[Array[Byte]],
    oldSize:    Long
  ): Result[xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof, JMerkleError] =
    consistencyProofOf(Hashes.hasher(a), tagged, position, leafHashes, oldSize)

  private def consistencyProofOf[H](
    h:          Hasher[H],
    tagged:     Boolean,
    position:   Int,
    leafHashes: java.util.List[Array[Byte]],
    oldSize:    Long
  ) = {
    given Hasher[H] = h
    given MerkleHashing[H] = hashing[H](tagged)
    leafRead(
      leafDigests[H](position, leafHashes)
        .flatMap(ds => CallerRead.refused(MerkleTree.fromLeafHashes[H](ds).consistencyProof(oldSize)))
        .map(consistencyOf)
    )
  }

  /** RFC 9162 section 2.1.3.2 under either hashing: `false` for a proof of another root or a path that does not fit. */
  def verifyInclusion(
    tagged:   Boolean,
    a:        Algorithm,
    root:     Array[Byte],
    leafHash: Array[Byte],
    proof:    xyz.kd5ujc.dilf4s.Merkle.InclusionProof
  ): Result[java.lang.Boolean, JMerkleError] = verifyInclusionOf(Hashes.hasher(a), tagged, root, leafHash, proof)

  private def verdict(r: Either[MerkleError, Unit]): Either[MerkleError, java.lang.Boolean] =
    r match {
      case Right(())                                                          => java.lang.Boolean.TRUE.asRight
      case Left(MerkleError.InvalidProof(_) | MerkleError.RootMismatch(_, _)) => java.lang.Boolean.FALSE.asRight
      case Left(other)                                                        => other.asLeft
    }

  private def verifyInclusionOf[H](
    h:        Hasher[H],
    tagged:   Boolean,
    root:     Array[Byte],
    leafHash: Array[Byte],
    proof:    xyz.kd5ujc.dilf4s.Merkle.InclusionProof
  ) = {
    given Hasher[H] = h
    given MerkleHashing[H] = hashing[H](tagged)
    merkle(
      for {
        r <- digest[H](root, MerkleError.DigestSubject.Root)
        l <- digest[H](leafHash, MerkleError.DigestSubject.LeafHash)
        p <- inclusion[H](proof)
        v <- verdict(MerkleVerifier.inclusion(r, l, p))
      } yield v
    )
  }

  /** RFC 9162 section 2.1.4.2 under either hashing. */
  def verifyConsistency(
    tagged:  Boolean,
    a:       Algorithm,
    oldRoot: Array[Byte],
    newRoot: Array[Byte],
    proof:   xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof
  ): Result[java.lang.Boolean, JMerkleError] = verifyConsistencyOf(Hashes.hasher(a), tagged, oldRoot, newRoot, proof)

  private def verifyConsistencyOf[H](
    h:       Hasher[H],
    tagged:  Boolean,
    oldRoot: Array[Byte],
    newRoot: Array[Byte],
    proof:   xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof
  ) = {
    given Hasher[H] = h
    given MerkleHashing[H] = hashing[H](tagged)
    merkle(
      for {
        o <- digest[H](oldRoot, MerkleError.DigestSubject.OldRoot)
        n <- digest[H](newRoot, MerkleError.DigestSubject.NewRoot)
        p <- consistency[H](proof)
        v <- verdict(MerkleVerifier.consistency(o, n, p))
      } yield v
    )
  }

  def encodeInclusion(a: Algorithm, p: xyz.kd5ujc.dilf4s.Merkle.InclusionProof): Result[CanonicalValue, JMerkleError] =
    encodeInclusionOf(Hashes.hasher(a), p)

  private def encodeInclusionOf[H](h: Hasher[H], p: xyz.kd5ujc.dilf4s.Merkle.InclusionProof) = {
    given Hasher[H] = h
    merkle(inclusion[H](p).flatMap(MerkleCodec.encodeInclusion[H]))
  }

  def decodeInclusion(a: Algorithm, v: CanonicalValue): Result[xyz.kd5ujc.dilf4s.Merkle.InclusionProof, JMerkleError] =
    decodeInclusionOf(Hashes.hasher(a), v)

  private def decodeInclusionOf[H](h: Hasher[H], v: CanonicalValue) = merkle(MerkleCodec.decodeInclusion[H](v)(using h).map(inclusionOf))

  def encodeConsistency(a: Algorithm, p: xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof): Result[CanonicalValue, JMerkleError] =
    encodeConsistencyOf(Hashes.hasher(a), p)

  private def encodeConsistencyOf[H](h: Hasher[H], p: xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof) = {
    given Hasher[H] = h
    merkle(consistency[H](p).flatMap(MerkleCodec.encodeConsistency[H]))
  }

  def decodeConsistency(a: Algorithm, v: CanonicalValue): Result[xyz.kd5ujc.dilf4s.Merkle.ConsistencyProof, JMerkleError] =
    decodeConsistencyOf(Hashes.hasher(a), v)

  private def decodeConsistencyOf[H](h: Hasher[H], v: CanonicalValue) = merkle(
    MerkleCodec.decodeConsistency[H](v)(using h).map(consistencyOf)
  )

  /** `merkle_verify`: whether `leaf` is at the proof's index of the dilf4s tree `(root, size)` (`MerkleCodec.verifyLeaf`). */
  def verifyLeaf(
    a:     Algorithm,
    root:  Array[Byte],
    size:  Long,
    leaf:  CanonicalValue,
    proof: CanonicalValue
  ): Result[java.lang.Boolean, JMerkleError] =
    verifyLeafOf(Hashes.hasher(a), root, size, leaf, proof)

  private def verifyLeafOf[H](h: Hasher[H], root: Array[Byte], size: Long, leaf: CanonicalValue, proof: CanonicalValue) =
    merkle(
      MerkleCodec
        .verifyLeaf[H](rootBytes[H](root)(using h), BigInt(size), leaf, proof)(using h, MerkleHashing.tagged[H](using h))
        .map(java.lang.Boolean.valueOf)
    )

  // ---- binary Patricia tries (docs/specs/trie.md), tagged hashing

  def fixed(bytes:       Int): Result[KeyMode, JTrieError] = trie(KeyMode.fixed(bytes))
  def variable(maxBytes: Int): Result[KeyMode, JTrieError] = trie(KeyMode.variable(maxBytes))
  def describe(m:        KeyMode): String = m.toString

  def isFixed(m: KeyMode): Boolean =
    m match {
      case _: KeyMode.Fixed    => true
      case _: KeyMode.Variable => false
    }

  def modeBytes(m: KeyMode): Int =
    m match {
      case f: KeyMode.Fixed    => f.bytes
      case v: KeyMode.Variable => v.maxBytes
    }

  /** A value's hash in a trie: the tagged hash of its commitment. */
  def trieValue(a: Algorithm, v: CanonicalValue): Result[Array[Byte], EncodeError] = trieValueOf(Hashes.hasher(a), v)

  private def trieValueOf[H](h: Hasher[H], v: CanonicalValue): Result[Array[Byte], EncodeError] =
    Values.result(
      ValueCommitment.source(v).bimap(e => new EncodeError.TooLarge(e.limit), TrieHashing.tagged[H](using h).valueOf(_).bytes.toArray)
    )

  /** The caller's entries of a trie to build: keys and their value hashes. */
  type Entries = java.util.List[java.util.Map.Entry[Array[Byte], Array[Byte]]]

  /** The caller's ranges to prove: each a lower bound and an upper bound, or empty for none. */
  type Ranges = java.util.List[java.util.Map.Entry[Array[Byte], java.util.Optional[Array[Byte]]]]

  /** `Trie.root`: the trie of `entries` ([[captured]], [[entriesFit]], then [[built]]), its root. */
  def trieRoot(a: Algorithm, m: KeyMode, entries: Entries): Result[Array[Byte], JTrieError] = trieRootOf(Hashes.hasher(a), m, entries)

  private def trieRootOf[H](h: Hasher[H], m: KeyMode, entries: Entries) = {
    given Hasher[H] = h
    read(
      for {
        es <- CallerRead.captured(entries, HostType.KEY_VALUE_HASH, 2)(entryParts)
        _  <- refused(entriesFit[H](m, es))
        t  <- refused(built[H](m, es))
      } yield t.root.bytes.toArray
    )
  }

  /**
   * `Trie.prove` of `keys`, `prefixes` and `ranges` (each `[from, until)`, no `until` unbounded) in the trie of
   * `entries`, as its canonical value (`TrieProofs.encode`). Each list is read once, in parameter order, and an element
   * of it the caller gives as null (or holding a null) is refused there ([[captured]]). Then, on the arrays as read,
   * before any is copied or hashed: each value hash's width and each entry's key ([[entriesFit]]), then each queried
   * key, against `m` as `Trie.prove` checks them (`KeyMode.path`). Only then are the arrays copied, the trie built and
   * the proof made: one heavier than `ProofInput.MaxProofWeight`, which no verifier decodes, is `TooLarge`.
   */
  def trieProve(
    a:        Algorithm,
    m:        KeyMode,
    entries:  Entries,
    keys:     java.util.List[Array[Byte]],
    prefixes: java.util.List[Array[Byte]],
    ranges:   Ranges
  ): Result[CanonicalValue, JTrieError] = trieProveOf(Hashes.hasher(a), m, entries, keys, prefixes, ranges)

  private def trieProveOf[H](
    h:        Hasher[H],
    m:        KeyMode,
    entries:  Entries,
    keys:     java.util.List[Array[Byte]],
    prefixes: java.util.List[Array[Byte]],
    ranges:   Ranges
  ) = {
    given Hasher[H] = h
    // the positions are Trie.prove's parameters
    read(
      for {
        es <- CallerRead.captured(entries, HostType.KEY_VALUE_HASH, 2)(entryParts)
        ks <- CallerRead.captured(keys, HostType.BYTES, 3)(Some(_))
        ps <- CallerRead.captured(prefixes, HostType.BYTES, 4)(Some(_))
        rs <- CallerRead.captured(ranges, HostType.MAP_ENTRY, 5)(rangeParts)
        _  <- refused(entriesFit[H](m, es))
        _  <- refused(ks.traverse_(k => m.path(ByteVector.view(k))))
        t  <- refused(built[H](m, es))
        p  <- refused(t.prove(ks.toList.map(bv), ps.toList.map(bv), rs.toList.map { case (f, u) => bv(f) -> u.map(bv) }))
        v  <- refused(TrieProofs.encode[H](p))
      } yield v
    )
  }

  /** An entry's key, then its value hash, each read once. */
  private def entryParts(e: java.util.Map.Entry[Array[Byte], Array[Byte]]): Option[(Array[Byte], Array[Byte])] =
    for {
      key  <- Option(e.getKey)
      hash <- Option(e.getValue)
    } yield key -> hash

  /** A range's lower bound, then its upper bound, each read once. */
  private def rangeParts(r: java.util.Map.Entry[Array[Byte], java.util.Optional[Array[Byte]]]): Option[(Array[Byte], Option[Array[Byte]])] =
    for {
      from  <- Option(r.getKey)
      until <- Option(r.getValue)
    } yield from -> until.toScala

  /**
   * A value hash as a digest of `H`, taken by `bytes` (a view to check it, a copy to keep it): another width is
   * `ValueHash` of `index`.
   */
  private def valueHash[H: Hasher](d: Array[Byte], index: Int, bytes: Array[Byte] => ByteVector): Either[TrieError, Digest[H]] =
    Digest.fromBytes[H](bytes(d)).leftMap(trieDigest(TrieError.DigestSubject.ValueHash(index)))

  /**
   * The entries as `Trie.fromEntries` would refuse them, checked on views of the arrays as read, nothing copied or
   * hashed: each value hash's width, in order, then each key against `m` (`KeyMode.path`, the reference's own check),
   * in order.
   */
  private def entriesFit[H: Hasher](m: KeyMode, es: Vector[(Array[Byte], Array[Byte])]): Either[TrieError, Unit] =
    es.zipWithIndex.traverse_ { case ((_, d), i) => valueHash[H](d, i, ByteVector.view(_)) } >>
    es.traverse_ { case (k, _) => m.path(ByteVector.view(k)) }

  /**
   * The trie of entries [[entriesFit]] has passed, each array copied (`Trie.fromEntries`: a repeated key keeps its last
   * value hash).
   */
  private def built[H: Hasher](m: KeyMode, es: Vector[(Array[Byte], Array[Byte])]): Either[TrieError, Trie[H]] =
    es.zipWithIndex.traverse { case ((k, d), i) => valueHash[H](d, i, bv).map(bv(k) -> _) }
      .flatMap(copied => Trie.fromEntries[H](m, copied.toList)(using TrieHashing.tagged[H]))

  /** A trie proof whose root has been checked: lookups, prefix listings and range listings over what it covers. */
  final class VerifiedTrie private[Proofs] (
    lookupOf: Array[Byte] => Either[TrieError, xyz.kd5ujc.dilf4s.Trie.Lookup],
    prefixOf: Array[Byte] => Option[List[(ByteVector, Array[Byte])]],
    rangeOf:  (Array[Byte], Option[Array[Byte]]) => Option[List[(ByteVector, Array[Byte])]]
  ) {
    private def listing(l: Option[List[(ByteVector, Array[Byte])]]): java.util.Optional[java.util.List[xyz.kd5ujc.dilf4s.Trie.Entry]] =
      l.fold(java.util.Optional.empty[java.util.List[xyz.kd5ujc.dilf4s.Trie.Entry]]())(es =>
        java.util.Optional.of(es.map { case (k, h) => new xyz.kd5ujc.dilf4s.Trie.Entry(k.toArray, h) }.asJava)
      )

    def lookup(key: Array[Byte]): Result[xyz.kd5ujc.dilf4s.Trie.Lookup, JTrieError] = trie(lookupOf(key))
    def prefix(p:   Array[Byte]): java.util.Optional[java.util.List[xyz.kd5ujc.dilf4s.Trie.Entry]] = listing(prefixOf(p))
    def range(from: Array[Byte], until: java.util.Optional[Array[Byte]]): java.util.Optional[java.util.List[xyz.kd5ujc.dilf4s.Trie.Entry]] =
      listing(rangeOf(from, Option.when(until.isPresent)(until.orElse(Array.emptyByteArray))))
  }

  /**
   * `TrieProofs.verify`: the proof decoded and its root recomputed under `m`; another root is `RootMismatch`. The
   * caller's root is checked first: one of the wrong width is `Encoding`, naming the root, before the proof is decoded
   * (docs/specs/conformance.md, "Decoding order").
   */
  def trieCheck(a: Algorithm, m: KeyMode, root: Array[Byte], proof: CanonicalValue): Result[VerifiedTrie, JTrieError] =
    trieCheckOf(Hashes.hasher(a), m, root, proof)

  private def trieCheckOf[H](h: Hasher[H], m: KeyMode, root: Array[Byte], proof: CanonicalValue): Result[VerifiedTrie, JTrieError] = {
    given Hasher[H] = h
    given TrieHashing[H] = TrieHashing.tagged[H]
    def entries(l: List[(scodec.bits.BitVector, Digest[H])]): List[(ByteVector, Array[Byte])] = l.map {
      case (p, d) => p.toByteVector -> d.bytes.toArray
    }
    Values.result(
      for {
        r <- digestOf[H](root).leftMap(e => Errors.trieError(trieDigest(TrieError.DigestSubject.Root)(e)))
        p <- TrieProofs.decode[H](proof).leftMap(Errors.trieError)
        v <- TrieProofs.verify(m, r, p).leftMap(Errors.trieError)
      } yield
        new VerifiedTrie(
          key =>
            m.path(bv(key))
              .map(v.lookup(_) match {
                case xyz.kd5ujc.accumulators.trie.Lookup.Present(d) => new xyz.kd5ujc.dilf4s.Trie.Lookup.Present(d.bytes.toArray)
                case xyz.kd5ujc.accumulators.trie.Lookup.Absent     => new xyz.kd5ujc.dilf4s.Trie.Lookup.Absent()
                case xyz.kd5ujc.accumulators.trie.Lookup.NotCovered => new xyz.kd5ujc.dilf4s.Trie.Lookup.NotCovered()
              }),
          pre => v.prefix(bv(pre).bits).map(entries),
          (from, until) => v.range(bv(from).bits, until.map(bv(_).bits)).map(entries)
        )
    )
  }

  def trieVerify(
    a:     Algorithm,
    m:     KeyMode,
    root:  Array[Byte],
    key:   Array[Byte],
    claim: java.util.Optional[CanonicalValue],
    proof: CanonicalValue
  ): Result[java.lang.Boolean, JTrieError] = trieVerifyOf(Hashes.hasher(a), m, root, key, claim, proof)

  private def trieVerifyOf[H](
    h:     Hasher[H],
    m:     KeyMode,
    root:  Array[Byte],
    key:   Array[Byte],
    claim: java.util.Optional[CanonicalValue],
    proof: CanonicalValue
  ) =
    trie(
      // the root's width, then the key's path and the claim's weight, the root and key on views, then the proof's
      // weight: a refusal before the proof decodes copies neither
      TrieProofs
        .trustedRoot[H](ByteVector.view(root))(using h)
        .flatMap(_ => TrieProofs.claimedKey(m, ByteVector.view(key), claimOf(claim)))
        .flatMap(_ => TrieProofs.boundedProof(proof))
        .flatMap(_ => TrieProofs.verifyClaim[H](m, bv(root), bv(key), claimOf(claim), proof)(using h, TrieHashing.tagged[H](using h)))
        .map(java.lang.Boolean.valueOf)
    )

  private def claimOf(claim: java.util.Optional[CanonicalValue]): Option[CanonicalValue] =
    Option.when(claim.isPresent)(claim.orElse(CanonicalValue.CNull))

  /**
   * A listing's trusted root, its width (`TrieProofs.trustedRoot`) checked on a view and then copied, before the binding
   * reads an element of the caller's entries (docs/specs/conformance.md section 4), so no caller code changes it.
   */
  private def listedRoot(a: Algorithm, root: Array[Byte]): Either[TrieError, ByteVector] =
    TrieProofs.trustedRoot(ByteVector.view(root))(using Hashes.hasher(a)).map(_ => bv(root))

  /**
   * A query's prefix or bound as the call gave it, copied before any of the caller's code runs: only its first bytes, one
   * more than `m`'s longest key. No later byte decides a comparison with a key of `m` (a prefix that long matches none;
   * a bound that long is after every key it begins), so the verdict is the whole query's, as TypeScript's `queryArg`
   * takes it.
   */
  private def queried(m: KeyMode, x: Array[Byte]): ByteVector = ByteVector.view(x).take(m.maxBits / 8 + 1).copy

  /** `trie_prefix_verify`'s root and prefix, taken ([[listedRoot]], [[queried]]) before a claim is read. */
  def triePrefixQuery(a: Algorithm, m: KeyMode, root: Array[Byte], prefix: Array[Byte]): Result[TriePrefixQuery, JTrieError] =
    trie(listedRoot(a, root).map(r => new TriePrefixQuery(r, queried(m, prefix))))

  /** `trie_range_verify`'s root and bounds, taken ([[listedRoot]], [[queried]]) before a claim is read. */
  def trieRangeQuery(
    a:     Algorithm,
    m:     KeyMode,
    root:  Array[Byte],
    from:  Array[Byte],
    until: java.util.Optional[Array[Byte]]
  ): Result[TrieRangeQuery, JTrieError] =
    trie(
      listedRoot(a, root).map(r =>
        new TrieRangeQuery(r, queried(m, from), Option.when(until.isPresent)(until.orElse(Array.emptyByteArray)).map(queried(m, _)))
      )
    )

  /** The caller's claimed entries, their values as the binding holds them, and the conversion of those values. */
  type Claims = java.util.List[? <: java.util.Map.Entry[Array[Byte], xyz.kd5ujc.dilf4s.Value]]
  type ClaimValue = java.util.function.Function[xyz.kd5ujc.dilf4s.Value, CanonicalValue]

  private def refused[A](e: Either[TrieError, A]): Either[CallerRead[TrieError], A] = CallerRead.refused(e)

  /** A trie call's outcome ([[CallerRead.outcome]]): a null the caller gave as the family's `TypeMismatch`. */
  private def read[A](e: Either[CallerRead[TrieError], A]): Result[A, JTrieError] =
    CallerRead.outcome(e)(Errors.trieError, new JTrieError.TypeMismatch(_))

  /**
   * The claims read so far: each that its own check passed, its key copied as it was read; and the first claim's
   * refusal, once one is refused, after which no key is copied or checked, only read for its null check.
   */
  private final case class Claimed(held: Vector[(ByteVector, CanonicalValue)], refusal: Option[TrieError]) {

    /**
     * The claim `key` holds `v`, read just now: checked on a view of the caller's key before any more of the caller's
     * code runs (`TrieProofs.claimedPath`: its value, then its key against the mode), then copied, so it is that key
     * whatever the caller does with the array later; once a claim is refused, taken no further.
     */
    def and(m: KeyMode, key: Array[Byte], v: CanonicalValue): Claimed =
      refusal.fold(
        TrieProofs.claimedPath(m, ByteVector.view(key), v).fold(e => copy(refusal = Some(e)), _ => copy(held = held :+ (bv(key) -> v)))
      )(_ => this)
  }

  /**
   * The claims, the list at `entriesAt`, read once ([[CallerRead.folded]]: each entry, its value, then its key; the
   * first null is `HostNull` of `KEY_VALUE` at its index, and nothing past it is read), each checked and copied as it
   * is read ([[Claimed.and]]); then the first claim refused, if one was, else the claims as the reference checks them
   * (`TrieProofs.claimedEntries`: each in order, then their values' weight together).
   */
  private def claimed(
    m:         KeyMode,
    entriesAt: Int,
    entries:   Claims,
    value:     ClaimValue
  ): Either[CallerRead[TrieError], List[(ByteVector, CanonicalValue)]] =
    CallerRead
      .folded(entries, HostType.KEY_VALUE, entriesAt)(Claimed(Vector.empty, None))((c, e) =>
        Option(e.getValue).map(value(_)).flatMap(v => Option(e.getKey).map(k => c.and(m, k, v)))
      )
      .leftWiden[CallerRead[TrieError]]
      .flatMap(c => refused(c.refusal.toLeft(c.held.toList)))
      .flatTap(cs => refused(TrieProofs.claimedEntries(m, cs)))

  /**
   * `trie_prefix_verify`: whether `entries`, in key order, are exactly the trie's entries under the query's prefix
   * (`TrieProofs.verifyPrefixClaims`): each entry before its key is copied, then the proof's weight, over the root and
   * prefix taken before the claims ([[triePrefixQuery]]).
   */
  def triePrefixVerify(
    a:         Algorithm,
    m:         KeyMode,
    query:     TriePrefixQuery,
    entriesAt: Int,
    entries:   Claims,
    value:     ClaimValue,
    proof:     CanonicalValue
  ): Result[java.lang.Boolean, JTrieError] = triePrefixOf(Hashes.hasher(a), m, query, entriesAt, entries, value, proof)

  private def triePrefixOf[H](
    h:         Hasher[H],
    m:         KeyMode,
    query:     TriePrefixQuery,
    entriesAt: Int,
    entries:   Claims,
    value:     ClaimValue,
    proof:     CanonicalValue
  ) =
    read(
      claimed(m, entriesAt, entries, value)
        .flatTap(_ => refused(TrieProofs.boundedProof(proof)))
        .flatMap(claims =>
          refused(
            TrieProofs.verifyPrefixClaims[H](m, query.root, query.prefix, claims, proof)(using h, TrieHashing.tagged[H](using h))
          )
        )
        .map(java.lang.Boolean.valueOf)
    )

  /**
   * `trie_range_verify`: whether `entries`, in key order, are exactly the trie's entries in the query's `[from, until)`
   * (`TrieProofs.verifyRangeClaims`): each entry (its null value, then its key) before its key is copied, the claims'
   * weight, then the proof (its weight first), over the root and bounds taken before the claims ([[trieRangeQuery]]).
   */
  def trieRangeVerify(
    a:         Algorithm,
    m:         KeyMode,
    query:     TrieRangeQuery,
    entriesAt: Int,
    entries:   Claims,
    value:     ClaimValue,
    proof:     CanonicalValue
  ): Result[java.lang.Boolean, JTrieError] = trieRangeOf(Hashes.hasher(a), m, query, entriesAt, entries, value, proof)

  private def trieRangeOf[H](
    h:         Hasher[H],
    m:         KeyMode,
    query:     TrieRangeQuery,
    entriesAt: Int,
    entries:   Claims,
    value:     ClaimValue,
    proof:     CanonicalValue
  ) =
    read(
      claimed(m, entriesAt, entries, value)
        .flatTap(_ => refused(TrieProofs.boundedProof(proof)))
        .flatMap(claims =>
          refused(
            TrieProofs.verifyRangeClaims[H](m, query.root, query.from, query.until, claims, proof)(using h, TrieHashing.tagged[H](using h))
          )
        )
        .map(java.lang.Boolean.valueOf)
    )

  // ---- versioned tries (docs/specs/versioned-trie.md), versions as unsigned integers of a fixed width

  private def versioned[A](e: Either[VersionedTrieError, A]): Result[A, JVersionedTrieError] =
    Values.result(e.left.map(Errors.versionedTrieError))

  def stateKey(s:  String): Result[String, JStateKeyError] = Values.result(StateKey.parse(s).bimap(Errors.stateKeyError, _.value))
  def namespace(s: String): Result[String, JStateKeyError] = Values.result(StateNamespace.parse(s).bimap(Errors.stateKeyError, _.value))

  def versionKey(width: Int, version: Long): Result[Array[Byte], JVersionedTrieError] =
    versioned(VersionKey.unsignedLong(width).flatMap(_.encode(version)).map(_.toArray))

  def versionOf(width: Int, key: Array[Byte]): Result[java.lang.Long, JVersionedTrieError] =
    versioned(VersionKey.unsignedLong(width).flatMap(_.decode(bv(key))).map(java.lang.Long.valueOf))

  /** A verified state proof: lookups and listings against the proven state. */
  final class State private[Proofs] (
    lookupOf:    StateKey => Either[VersionedTrieError, Option[Array[Byte]]],
    holdsOf:     (StateKey, Option[CanonicalValue]) => Either[VersionedTrieError, Boolean],
    namespaceOf: StateNamespace => Either[VersionedTrieError, List[(String, Array[Byte])]],
    rangeOf:     (StateKey, Option[StateKey]) => Either[VersionedTrieError, List[(String, Array[Byte])]]
  ) {
    private def key(k: String): Either[VersionedTrieError, StateKey] = StateKey.parse(k).leftMap(VersionedTrieError.Key(_))

    private def listing(l: List[(String, Array[Byte])]): java.util.List[java.util.Map.Entry[String, Array[Byte]]] =
      l.map { case (k, h) => java.util.Map.entry(k, h) }.asJava

    def lookup(k: String): Result[java.util.Optional[Array[Byte]], JVersionedTrieError] =
      versioned(key(k).flatMap(lookupOf).map(_.fold(java.util.Optional.empty[Array[Byte]]())(java.util.Optional.of)))

    def holds(k: String, value: java.util.Optional[CanonicalValue]): Result[java.lang.Boolean, JVersionedTrieError] =
      versioned(key(k).flatMap(holdsOf(_, Option.when(value.isPresent)(value.orElse(CanonicalValue.CNull)))).map(java.lang.Boolean.valueOf))

    def namespace(ns: String): Result[java.util.List[java.util.Map.Entry[String, Array[Byte]]], JVersionedTrieError] =
      versioned(StateNamespace.parse(ns).leftMap(VersionedTrieError.Key(_)).flatMap(namespaceOf).map(listing))

    def range(
      from:  String,
      until: java.util.Optional[String]
    ): Result[java.util.List[java.util.Map.Entry[String, Array[Byte]]], JVersionedTrieError] =
      versioned(
        (key(from), Option.when(until.isPresent)(until.orElse("")).traverse(key)).tupled.flatMap { case (f, u) => rangeOf(f, u) }
          .map(listing)
      )
  }

  private def state[H](s: VerifiedState[H]): State = {
    def listed(l: List[(StateKey, Digest[H])]): List[(String, Array[Byte])] = l.map { case (k, d) => k.value -> d.bytes.toArray }
    new State(
      k => s.lookup(k).map(_.map(_.bytes.toArray)),
      (k, v) => s.holds(k, v),
      ns => s.namespace(ns).map(listed),
      (f, u) => s.range(f, u).map(listed)
    )
  }

  /**
   * The key width, the trusted root, then what the query names (`asked`: its versions, and a range's claims), each a
   * caller's argument checked before the proof is decoded (conformance.md section 5, stage 1), then the proof.
   */
  private def withAsked[H, B, A](
    width: Int,
    root:  Array[Byte],
    proof: CanonicalValue,
    asked: VersionKey[Long] => Either[VersionedTrieError, B]
  )(
    f: (VersionKey[Long], Digest[H], VersionedTrieProof[Long, H], B) => Either[VersionedTrieError, A]
  )(using h: Hasher[H]): Either[VersionedTrieError, A] =
    for {
      v <- VersionKey.unsignedLong(width)
      r <- digestOf[H](root).leftMap(e => VersionedTrieError.Malformed(MalformedReason.Digest(e, DigestSubject.Root)): VersionedTrieError)
      b <- asked(v)
      p <- VersionedTrieWire.decodeProof[Long, H](proof)(using v, h)
      x <- f(v, r, p, b)
    } yield x

  /** [[withAsked]] of a query whose checked arguments the verifier reads again by their own values. */
  private def withVersions[H, A](
    width: Int,
    root:  Array[Byte],
    proof: CanonicalValue,
    asked: VersionKey[Long] => Either[VersionedTrieError, Unit] = (_: VersionKey[Long]) => ().asRight[VersionedTrieError]
  )(
    f: (VersionKey[Long], Digest[H], VersionedTrieProof[Long, H]) => Either[VersionedTrieError, A]
  )(using h: Hasher[H]): Either[VersionedTrieError, A] =
    withAsked[H, Unit, A](width, root, proof, asked)((v, r, p, _) => f(v, r, p))

  /** A version a query names, checked by the key before the proof is decoded. */
  private def version(u: Long)(v: VersionKey[Long]): Either[VersionedTrieError, Unit] = v.keyOf(u).void

  /**
   * A claimed state root as a digest of `H`, its width checked before it is copied (a caller's array of another width is
   * never copied), or `Malformed` naming it.
   */
  private def claimedRoot[H: Hasher](b: Array[Byte]): Either[VersionedTrieError, Digest[H]] =
    digestOf[H](b).leftMap(x => VersionedTrieError.Malformed(MalformedReason.Digest(x, DigestSubject.StateRoot)))

  def verifyState(width: Int, a: Algorithm, root: Array[Byte], proof: CanonicalValue): Result[State, JVersionedTrieError] =
    verifyStateOf(Hashes.hasher(a), width, root, proof)

  private def verifyStateOf[H](h: Hasher[H], width: Int, root: Array[Byte], proof: CanonicalValue) = {
    given Hasher[H] = h
    given TrieHashing[H] = TrieHashing.tagged[H]
    versioned(withVersions[H, State](width, root, proof)((v, r, p) => VersionedTrieVerifier.verifyState[Long, H](r, p)(using v).map(state)))
  }

  def verifyHistoricalKey(
    width:   Int,
    a:       Algorithm,
    root:    Array[Byte],
    proof:   CanonicalValue,
    version: Long
  ): Result[State, JVersionedTrieError] =
    verifyHistoricalOf(Hashes.hasher(a), width, root, proof, version)

  private def verifyHistoricalOf[H](h: Hasher[H], width: Int, root: Array[Byte], proof: CanonicalValue, version: Long) = {
    given Hasher[H] = h
    given TrieHashing[H] = TrieHashing.tagged[H]
    versioned(
      withVersions[H, State](width, root, proof, Proofs.version(version))((v, r, p) =>
        VersionedTrieVerifier.verifyHistoricalKey[Long, H](r, p, version)(using v).map(state)
      )
    )
  }

  def verifyHead(
    width: Int,
    a:     Algorithm,
    root:  Array[Byte],
    proof: CanonicalValue
  ): Result[xyz.kd5ujc.dilf4s.VersionedTrie.Head, JVersionedTrieError] =
    verifyHeadOf(Hashes.hasher(a), width, root, proof)

  private def verifyHeadOf[H](h: Hasher[H], width: Int, root: Array[Byte], proof: CanonicalValue) = {
    given Hasher[H] = h
    given TrieHashing[H] = TrieHashing.tagged[H]
    versioned(
      withVersions[H, xyz.kd5ujc.dilf4s.VersionedTrie.Head](width, root, proof)((v, r, p) =>
        VersionedTrieVerifier
          .verifyHead[Long, H](r, p)(using v)
          .map(hd => new xyz.kd5ujc.dilf4s.VersionedTrie.Head(hd.version, hd.stateRoot.bytes.toArray, hd.historyRoot.bytes.toArray))
      )
    )
  }

  def verifyVersion(
    width:   Int,
    a:       Algorithm,
    root:    Array[Byte],
    proof:   CanonicalValue,
    version: Long
  ): Result[java.util.Optional[Array[Byte]], JVersionedTrieError] =
    verifyVersionOf(Hashes.hasher(a), width, root, proof, version)

  private def verifyVersionOf[H](h: Hasher[H], width: Int, root: Array[Byte], proof: CanonicalValue, version: Long) = {
    given Hasher[H] = h
    given TrieHashing[H] = TrieHashing.tagged[H]
    versioned(
      withVersions[H, java.util.Optional[Array[Byte]]](width, root, proof, Proofs.version(version))((v, r, p) =>
        VersionedTrieVerifier
          .verifyVersion[Long, H](r, p, version)(using v)
          .map(_.fold(java.util.Optional.empty[Array[Byte]]())(d => java.util.Optional.of(d.bytes.toArray)))
      )
    )
  }

  def verifyVersions(
    width:   Int,
    a:       Algorithm,
    root:    Array[Byte],
    proof:   CanonicalValue,
    from:    Long,
    until:   java.util.OptionalLong,
    claimed: java.util.List[java.util.Map.Entry[java.lang.Long, Array[Byte]]]
  ): Result[java.lang.Boolean, JVersionedTrieError] = verifyVersionsOf(Hashes.hasher(a), width, root, proof, from, until, claimed)

  private def verifyVersionsOf[H](
    h:       Hasher[H],
    width:   Int,
    root:    Array[Byte],
    proof:   CanonicalValue,
    from:    Long,
    until:   java.util.OptionalLong,
    claimed: java.util.List[java.util.Map.Entry[java.lang.Long, Array[Byte]]]
  ) = {
    given Hasher[H] = h
    given TrieHashing[H] = TrieHashing.tagged[H]
    val upper = Option.when(until.isPresent)(until.orElse(0L))
    CallerRead.outcome(
      // the claims, the list at argument 6, read once: each entry, then its version, then its root
      CallerRead
        .captured(claimed, HostType.VERSION_ROOT, 6)(e => Option(e.getKey).flatMap(u => Option(e.getValue).map(u.longValue -> _)))
        .flatMap(read =>
          CallerRead.refused(
            withAsked[H, List[(Long, Digest[H])], java.lang.Boolean](
              width,
              root,
              proof,
              // the range's ends, then each claim's version and root, in order: each root copied only once its width is
              // the digest's
              v =>
                Proofs.version(from)(v) >> upper.traverse_(u => Proofs.version(u)(v)) >>
                read.toList.traverse { case (u, r) => Proofs.version(u)(v) >> claimedRoot[H](r).map(u -> _) }
            )((v, r, p, cs) => VersionedTrieVerifier.verifyVersions[Long, H](r, p, from, upper, cs)(using v).map(java.lang.Boolean.valueOf))
          )
        )
    )(Errors.versionedTrieError, new JVersionedTrieError.TypeMismatch(_))
  }

  def verifyAsOf(
    width:   Int,
    a:       Algorithm,
    root:    Array[Byte],
    proof:   CanonicalValue,
    version: Long
  ): Result[java.util.Optional[java.util.Map.Entry[java.lang.Long, Array[Byte]]], JVersionedTrieError] =
    verifyAsOfOf(Hashes.hasher(a), width, root, proof, version)

  private def verifyAsOfOf[H](h: Hasher[H], width: Int, root: Array[Byte], proof: CanonicalValue, version: Long) = {
    given Hasher[H] = h
    given TrieHashing[H] = TrieHashing.tagged[H]
    versioned(
      withVersions[H, java.util.Optional[java.util.Map.Entry[java.lang.Long, Array[Byte]]]](width, root, proof, Proofs.version(version))(
        (v, r, p) =>
          VersionedTrieVerifier
            .verifyAsOf[Long, H](r, p, version)(using v)
            .map(_.fold(java.util.Optional.empty[java.util.Map.Entry[java.lang.Long, Array[Byte]]]()) {
              case (u, s) => java.util.Optional.of(java.util.Map.entry(java.lang.Long.valueOf(u), s.bytes.toArray))
            })
      )
    )
  }

  // ---- Poseidon over BN254's scalar field, and its Merkle tree (docs/specs/zk.md sections 3 and 4)

  private def poseidon[A](e: Either[xyz.kd5ujc.core.hash.PoseidonError, A]): Result[A, JPoseidonError] =
    Values.result(e.left.map(Errors.poseidonError))
  private def poseidonTree[A](e: Either[PoseidonMerkleError, A]): Result[A, JPoseidonMerkleError] =
    Values.result(e.left.map(Errors.poseidonMerkleError))

  val FrModulus: java.math.BigInteger = Fr.Modulus.bigInteger
  val PoseidonMaxInputs: Int = Poseidon.MaxInputs
  val PoseidonMaxDepth: Int = PoseidonMerkleTree.MaxDepth

  private def fr(f:  java.math.BigInteger): Either[xyz.kd5ujc.core.hash.PoseidonError, Fr] = Fr.from(BigInt(f))
  private def out(f: Fr): java.math.BigInteger = f.value.bigInteger

  def frCheck(f:  java.math.BigInteger): Result[java.math.BigInteger, JPoseidonError] = poseidon(fr(f).map(out))
  def frReduce(f: java.math.BigInteger): java.math.BigInteger = out(Fr.reduce(BigInt(f)))

  /** The inputs, the list at argument 0, read once ([[CallerRead.captured]]); then each in the field, then hashed. */
  def poseidonHash(inputs: java.util.List[java.math.BigInteger]): Result[java.math.BigInteger, JPoseidonError] =
    CallerRead.outcome(
      CallerRead
        .captured(inputs, HostType.INTEGER, 0)(Some(_))
        .flatMap(is => CallerRead.refused(is.traverse(fr).flatMap(Poseidon.hash).map(out)))
    )(Errors.poseidonError, new JPoseidonError.TypeMismatch(_))

  def poseidonCompress(l: java.math.BigInteger, r: java.math.BigInteger): Result[java.math.BigInteger, JPoseidonError] =
    poseidon((fr(l), fr(r)).mapN(Poseidon.compress).map(out))

  private def proofOf(p: PoseidonMerkleProof): xyz.kd5ujc.dilf4s.Poseidon.MerkleProof =
    new xyz.kd5ujc.dilf4s.Poseidon.MerkleProof(p.position.bigInteger, p.siblings.map(out).asJava)

  /** The reference's proof of `p`: positions and siblings checked (`PoseidonMerkleProof.from`), each sibling in Fr. */
  private def proof(
    p: xyz.kd5ujc.dilf4s.Poseidon.MerkleProof
  ): Either[PoseidonMerkleError, PoseidonMerkleProof] =
    indexed(p.siblings())((s, i) => fr(s).leftMap(PoseidonMerkleProof.element(PoseidonMerkleError.ElementSubject.Sibling(i))))
      .flatMap(PoseidonMerkleProof.from(BigInt(p.position()), _))

  def poseidonProofCheck(p: xyz.kd5ujc.dilf4s.Poseidon.MerkleProof): Result[xyz.kd5ujc.dilf4s.Poseidon.MerkleProof, JPoseidonMerkleError] =
    poseidonTree(proof(p).map(proofOf))

  /** `f`, an element of Fr (the reference's types hold no other), or `Encoding` naming `subject`. */
  private def element(subject: PoseidonMerkleError.ElementSubject, f: java.math.BigInteger): Either[PoseidonMerkleError, Fr] =
    fr(f).leftMap(PoseidonMerkleProof.element(subject))

  def poseidonComputeRoot(
    leaf: java.math.BigInteger,
    p:    xyz.kd5ujc.dilf4s.Poseidon.MerkleProof
  ): Result[java.math.BigInteger, JPoseidonMerkleError] =
    poseidonTree((element(PoseidonMerkleError.ElementSubject.Leaf, leaf), proof(p)).mapN(PoseidonMerkleTree.computeRoot).map(out))

  /**
   * The verifier's depth, in `1..MaxDepth`, then a path of exactly that many siblings: both checked before the leaf, a
   * sibling, the position or the root is read.
   */
  private def expectedDepth(depth: Int, p: xyz.kd5ujc.dilf4s.Poseidon.MerkleProof): Either[PoseidonMerkleError, Int] =
    depthFits(depth, p.siblings().size)

  private def depthFits(depth: Int, siblings: Int): Either[PoseidonMerkleError, Int] =
    Either
      .cond(depth >= 1 && depth <= PoseidonMerkleTree.MaxDepth, depth, PoseidonMerkleError.depth(BigInt(depth)))
      .flatMap(d => Either.cond(siblings == d, d, PoseidonMerkleError.DepthMismatch(d.toLong, siblings.toLong)))

  /**
   * `PoseidonMerkleTree.verifyInclusion`: the depth's range first, then the leaf, the proof and the root, each as the
   * reference types it.
   */
  def poseidonVerifyInclusion(
    leaf:  java.math.BigInteger,
    p:     xyz.kd5ujc.dilf4s.Poseidon.MerkleProof,
    root:  java.math.BigInteger,
    depth: Int
  ): Result[java.lang.Boolean, JPoseidonMerkleError] =
    poseidonTree(
      expectedDepth(depth, p)
        .flatMap(d =>
          (element(PoseidonMerkleError.ElementSubject.Leaf, leaf), proof(p), element(PoseidonMerkleError.ElementSubject.Root, root))
            .flatMapN(PoseidonMerkleTree.verifyInclusion(_, _, _, d))
        )
        .map(java.lang.Boolean.valueOf)
    )

  /** `PoseidonMerkleTree.verifyAbsence`: the depth's range first, then the proof and the root. */
  def poseidonVerifyAbsence(
    p:     xyz.kd5ujc.dilf4s.Poseidon.MerkleProof,
    root:  java.math.BigInteger,
    depth: Int
  ): Result[java.lang.Boolean, JPoseidonMerkleError] =
    poseidonTree(
      expectedDepth(depth, p)
        .flatMap(d =>
          (proof(p), element(PoseidonMerkleError.ElementSubject.Root, root)).flatMapN(PoseidonMerkleTree.verifyAbsence(_, _, d))
        )
        .map(java.lang.Boolean.valueOf)
    )

  def poseidonToValue(p: xyz.kd5ujc.dilf4s.Poseidon.MerkleProof): Result[CanonicalValue, JPoseidonMerkleError] =
    poseidonTree(proof(p).flatMap(PoseidonMerkleProof.toCanonical))

  def poseidonFromValue(v: CanonicalValue): Result[xyz.kd5ujc.dilf4s.Poseidon.MerkleProof, JPoseidonMerkleError] =
    poseidonTree(PoseidonMerkleProof.fromCanonical(v).map(proofOf))

  /** A tree call's outcome ([[CallerRead.outcome]]): a null the caller gave as the family's `TypeMismatch`. */
  private def treeRead[A](e: Either[CallerRead[PoseidonMerkleError], A]): Result[A, JPoseidonMerkleError] =
    CallerRead.outcome(e)(Errors.poseidonMerkleError, new JPoseidonMerkleError.TypeMismatch(_))

  /**
   * The tree of `depth` with the caller's entries, the list at argument 1, read once ([[CallerRead.captured]]: each
   * entry, then its position, then its leaf); then each leaf in the field, in order, then each position against
   * `2^depth`, in order, before anything is hashed ([[PoseidonMerkleTree.fromEntries]]), and the tree.
   */
  private def tree(
    depth:   Int,
    entries: java.util.List[java.util.Map.Entry[java.math.BigInteger, java.math.BigInteger]]
  ): Either[CallerRead[PoseidonMerkleError], PoseidonMerkleTree] =
    CallerRead
      .captured(entries, HostType.POSITIONED_LEAF, 1)(e => Option(e.getKey).flatMap(p => Option(e.getValue).map(p -> _)))
      .flatMap(es =>
        CallerRead.refused(
          es.zipWithIndex.traverse {
            case ((p, leaf), i) =>
              fr(leaf).bimap(PoseidonMerkleProof.element(PoseidonMerkleError.ElementSubject.Entry(i)), BigInt(p) -> _)
          }
            .flatMap(ls => PoseidonMerkleTree.fromEntries(depth, ls))
        )
      )

  def poseidonTreeRoot(
    depth:   Int,
    entries: java.util.List[java.util.Map.Entry[java.math.BigInteger, java.math.BigInteger]]
  ): Result[java.math.BigInteger, JPoseidonMerkleError] =
    treeRead(tree(depth, entries).map(t => out(t.root)))

  def poseidonTreeProof(
    depth:    Int,
    entries:  java.util.List[java.util.Map.Entry[java.math.BigInteger, java.math.BigInteger]],
    position: java.math.BigInteger
  ): Result[xyz.kd5ujc.dilf4s.Poseidon.MerkleProof, JPoseidonMerkleError] =
    treeRead(tree(depth, entries).flatMap(t => CallerRead.refused(t.proof(BigInt(position)))).map(proofOf))

  def poseidonZeroHashes(depth: Int): Result[java.util.List[java.math.BigInteger], JPoseidonMerkleError] =
    poseidonTree(PoseidonMerkleTree.empty(depth).map(_.zeroHashes.map(out).asJava))

  // ---- BN254 (EIP-196/197) on the reference engine, and SP1's Groth16 wrapper (docs/specs/zk.md sections 1 and 2)

  private def zk[A](e: Either[xyz.kd5ujc.crypto.zk.ZkError, A]): Result[A, JZkError] = Values.result(e.left.map(Errors.zkError))

  private val engine: Bn254Engine = Bn254Engine.reference

  // each width is measured before an argument is copied (docs/specs/zk.md section 1), so a refusal of one copies nothing
  def bn254Add(a: Array[Byte], b: Array[Byte]): Result[Array[Byte], JZkError] =
    zk(Bn254Engine.addWidths(a.length.toLong, b.length.toLong) >> engine.add(bv(a), bv(b)).map(_.toArray))

  def bn254Mul(p: Array[Byte], k: Array[Byte]): Result[Array[Byte], JZkError] =
    zk(Bn254Engine.mulWidths(p.length.toLong, k.length.toLong) >> engine.mul(bv(p), bv(k)).map(_.toArray))

  /**
   * The pairs, the list at argument 0, read once ([[CallerRead.captured]]: each entry, then its G1 point, then its G2
   * point); then every width, then the points and the product.
   */
  def bn254Pairing(pairs: java.util.List[java.util.Map.Entry[Array[Byte], Array[Byte]]]): Result[java.lang.Boolean, JZkError] =
    CallerRead.outcome(
      CallerRead
        .captured(pairs, HostType.POINT_PAIR, 0)(e => Option(e.getKey).flatMap(a => Option(e.getValue).map(a -> _)))
        .flatMap(asked =>
          CallerRead.refused(
            Bn254Engine.pairingWidths(asked.map { case (a, b) => a.length.toLong -> b.length.toLong }) >>
            engine.pairing(asked.map { case (a, b) => bv(a) -> bv(b) }).map(java.lang.Boolean.valueOf)
          )
        )
    )(Errors.zkError, new JZkError.TypeMismatch(_))

  def sp1Verify(programVKey: Array[Byte], publicValues: Array[Byte], proof: Array[Byte]): Result[Verified, JGroth16Error] =
    Values.result(
      (Sp1Groth16.widths(programVKey.length.toLong, proof.length.toLong) >>
      Sp1Groth16.verify(engine)(bv(programVKey), bv(publicValues), bv(proof))).bimap(Errors.groth16Error, _ => Verified.VERIFIED)
    )

  def sp1HashPublicValues(publicValues: Array[Byte]): java.math.BigInteger = Sp1Groth16.hashPublicValues(bv(publicValues)).bigInteger

  val Sp1ProofLength: Long = Sp1Groth16.ProofLength
  val Sp1VkRoot: java.math.BigInteger = Sp1Groth16.VkRoot.bigInteger
}

/**
 * `trie_prefix_verify`'s trusted root and prefix as the call gave them, taken before any of the caller's code runs
 * (`Proofs.triePrefixQuery`): opaque to the binding, which passes it to `Proofs.triePrefixVerify`.
 */
final class TriePrefixQuery private[internal] (private[internal] val root: ByteVector, private[internal] val prefix: ByteVector)

/**
 * `trie_range_verify`'s trusted root and bounds as the call gave them, taken before any of the caller's code runs
 * (`Proofs.trieRangeQuery`): opaque to the binding, which passes it to `Proofs.trieRangeVerify`.
 */
final class TrieRangeQuery private[internal] (
  private[internal] val root:  ByteVector,
  private[internal] val from:  ByteVector,
  private[internal] val until: Option[ByteVector]
)
