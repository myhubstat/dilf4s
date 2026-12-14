package xyz.kd5ujc.accumulators.poseidon

import cats.syntax.all._

import scala.annotation.tailrec
import scala.collection.immutable.TreeMap

import xyz.kd5ujc.accumulators.ProofInput
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor, MagnitudeBits}
import xyz.kd5ujc.core.hash.{Fr, Poseidon, PoseidonError}
import xyz.kd5ujc.models.poseidon.{PoseidonMerkleProof => Wire}

/**
 * A path of sibling digests, **root-first** (the order the SP1 shielded-transfer circuit consumes), valid by
 * construction: `0 <= position < 2^depth`, and every sibling is an [[Fr]]. Built by a tree, by [[PoseidonMerkleProof.from]],
 * or decoded from its wire form, so computing a root from one is total.
 */
final case class PoseidonMerkleProof private (position: BigInt, siblings: Vector[Fr]) {
  def depth: Int = siblings.size
}

object PoseidonMerkleProof {

  def from(position: BigInt, siblings: Vector[Fr]): Either[PoseidonMerkleError, PoseidonMerkleProof] =
    Either.cond(
      siblings.size <= PoseidonMerkleTree.MaxDepth && position >= 0 && position < (BigInt(1) << siblings.size),
      new PoseidonMerkleProof(position, siblings),
      PoseidonMerkleError.position(position, siblings.size.toLong)
    )

  /** A value outside `[0, r)` as `Encoding`, naming which element it is and retaining the field's refusal. */
  def element(subject: PoseidonMerkleError.ElementSubject)(cause: PoseidonError): PoseidonMerkleError =
    PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.Element(subject, cause))

  /**
   * The wire form of shared/schemas/poseidon.cddl, through its generated codec, within `ProofInput.MaxProofWeight`. The
   * type bounds it (a position below 2^256 and at most `MaxDepth` siblings, each a field element, about a thousand of
   * weight in all), so it never meets the budget; past it would be `Encoding` as `ProofWeight` with the budget.
   */
  def toCanonical(p: PoseidonMerkleProof): Either[PoseidonMerkleError, CanonicalValue] =
    Wire.codec
      .encodeWithin(Wire(p.position, p.siblings.map(_.value)), ProofInput.MaxProofWeight)
      .leftMap {
        case e: CanonicalError => PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.Canonical(e))
        case t: Cbor.TooLarge  => PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.ProofWeight(t.limit.toLong))
      }

  /**
   * The schema fixes shape and field ranges; this adds the invariant it cannot state (`position < 2^depth`). A proof
   * heavier than `ProofInput.MaxProofWeight` is `Encoding`, refused before it is decoded. A sibling not below `r` is
   * named by its position and bit length, never its digits (docs/specs/conformance.md §2).
   */
  def fromCanonical(v: CanonicalValue): Either[PoseidonMerkleError, PoseidonMerkleProof] =
    for {
      _ <- ProofInput.bounded(v)(limit => PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.ProofWeight(limit)))
      w <- Wire.codec.decoder.decode(v).leftMap(e => PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.Decode(e)))
      siblings <- w.siblings.zipWithIndex.traverse {
        case (x, i) => Fr.from(x).leftMap(PoseidonMerkleProof.element(PoseidonMerkleError.ElementSubject.Sibling(i)))
      }
      proof <- from(w.position, siblings)
    } yield proof
}

/**
 * A sparse, fixed-depth Poseidon Merkle tree of field elements at positions `[0, 2^depth)`, compatible with metakit's
 * `PoseidonMerkleTree` and the SP1 shielded-transfer circuit: empty leaves are 0, a node is `poseidon([left, right])`,
 * and empty subtrees have the precomputed zero hashes. A leaf set to 0 is indistinguishable from an empty one, so an
 * absence proof is an inclusion proof of 0. Leaves and roots are [[Fr]], so only positions can be out of range.
 *
 * Positions are the caller's, and a `BigInt`'s hash code is trivially collidable (every `(x << 32) | x` hashes to 0), so
 * they are only ever compared: `nodes(level)` holds that level's non-empty nodes by index, and every map is a `TreeMap`.
 */
final class PoseidonMerkleTree private (
  val depth:          Int,
  val zeroHashes:     Vector[Fr],
  private val nodes:  Vector[TreeMap[BigInt, Fr]],
  private val leaves: TreeMap[BigInt, Fr]
) {

  def capacity: BigInt = BigInt(1) << depth
  def root: Fr = node(depth, BigInt(0))

  private def node(level: Int, idx: BigInt): Fr = nodes.lift(level).flatMap(_.get(idx)).getOrElse(zeroHashes(level))

  private def checkPosition(position: BigInt): Either[PoseidonMerkleError, BigInt] =
    Either.cond(position >= 0 && position < capacity, position, PoseidonMerkleError.position(position, depth.toLong))

  def leafAt(position: BigInt): Either[PoseidonMerkleError, Fr] = checkPosition(position).map(leaves.getOrElse(_, Fr.Zero))

  def insert(position: BigInt, leaf: Fr): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    checkPosition(position).map { _ =>
      @tailrec def climb(level: Int, idx: BigInt, digest: Fr, acc: Vector[TreeMap[BigInt, Fr]]): Vector[TreeMap[BigInt, Fr]] = {
        val here = acc.lift(level).map(m => if (digest == zeroHashes(level)) m - idx else m.updated(idx, digest))
        val acc1 = here.fold(acc)(acc.updated(level, _))
        if (level == depth) acc1
        else {
          val right = position.testBit(level)
          val sibling = here.flatMap(_.get(if (right) idx - 1 else idx + 1)).getOrElse(zeroHashes(level))
          climb(level + 1, idx >> 1, if (right) Poseidon.compress(sibling, digest) else Poseidon.compress(digest, sibling), acc1)
        }
      }
      new PoseidonMerkleTree(
        depth,
        zeroHashes,
        climb(0, position, leaf, nodes),
        if (leaf == Fr.Zero) leaves - position else leaves.updated(position, leaf)
      )
    }

  def insertAll(entries: Iterable[(BigInt, Fr)]): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    entries.toList.foldM(this) { case (t, (p, l)) => t.insert(p, l) }

  def proof(position: BigInt): Either[PoseidonMerkleError, PoseidonMerkleProof] =
    checkPosition(position).flatMap { _ =>
      @tailrec def collect(level: Int, idx: BigInt, acc: List[Fr]): List[Fr] =
        if (level == depth) acc
        else
          collect(
            level + 1,
            idx >> 1,
            node(level, if (position.testBit(level)) idx - 1 else idx + 1) :: acc
          )
      PoseidonMerkleProof.from(position, collect(0, position, Nil).toVector)
    }

  def absenceProof(position: BigInt): Either[PoseidonMerkleError, PoseidonMerkleProof] =
    leafAt(position)
      .flatMap(l => Either.cond(l == Fr.Zero, (), PoseidonMerkleError.OccupiedPosition(MagnitudeBits.of(position).toLong)))
      .flatMap(_ => proof(position))
}

object PoseidonMerkleTree {

  val DefaultDepth: Int = 32
  val MaxDepth: Int = xyz.kd5ujc.models.limits.PoseidonMaxDepth

  def zeroHashes(depth: Int): Vector[Fr] =
    (1 to depth).scanLeft(Fr.Zero)((prev, _) => Poseidon.compress(prev, prev)).toVector

  def empty(depth: Int = DefaultDepth): Either[PoseidonMerkleError, PoseidonMerkleTree] = empty(depth, Ordering.BigInt)

  /** [[empty]], comparing positions in `positions`: production passes `Ordering.BigInt`, and a test counts its calls. */
  private[poseidon] def empty(depth: Int, positions: Ordering[BigInt]): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    Either.cond(
      depth >= 1 && depth <= MaxDepth,
      new PoseidonMerkleTree(
        depth,
        zeroHashes(depth),
        Vector.fill(depth + 1)(TreeMap.empty[BigInt, Fr](using positions)),
        TreeMap.empty(using positions)
      ),
      PoseidonMerkleError.depth(BigInt(depth))
    )

  /** Total: the proof's position fits its depth and every value is a field element, by construction. */
  def computeRoot(leaf: Fr, proof: PoseidonMerkleProof): Fr =
    proof.siblings.reverse.zipWithIndex.foldLeft(leaf) {
      case (cur, (sib, level)) =>
        if (proof.position.testBit(level)) Poseidon.compress(sib, cur) else Poseidon.compress(cur, sib)
    }

  /**
   * Whether `proof` places `leaf` under `root` in a tree of `depth`, the verifier's own depth (zk.md §4): a path's length
   * is the prover's choice, and a shorter one authenticates an inner node as a leaf. A depth outside `1..MaxDepth` is
   * `Depth`, checked first; a path of any other length is `DepthMismatch`; a path of that length is `true` or `false`.
   */
  def verifyInclusion(leaf: Fr, proof: PoseidonMerkleProof, root: Fr, depth: Int): Either[PoseidonMerkleError, Boolean] =
    for {
      _ <- Either.cond(depth >= 1 && depth <= MaxDepth, (), PoseidonMerkleError.depth(BigInt(depth)))
      _ <- Either.cond(proof.depth == depth, (), PoseidonMerkleError.DepthMismatch(depth.toLong, proof.depth.toLong))
    } yield computeRoot(leaf, proof) == root

  /** [[verifyInclusion]] of the empty leaf, 0. */
  def verifyAbsence(proof: PoseidonMerkleProof, root: Fr, depth: Int): Either[PoseidonMerkleError, Boolean] =
    verifyInclusion(Fr.Zero, proof, root, depth)
}
