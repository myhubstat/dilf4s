package xyz.kd5ujc.accumulators.poseidon

import cats.syntax.all._

import scala.annotation.tailrec
import scala.collection.immutable.LazyList.#::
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
 * A node, an empty subtree's included, is hashed with `compress`: production's is `Poseidon.compress`, and a test counts
 * its calls.
 */
final class PoseidonMerkleTree private (
  val depth:            Int,
  val zeroHashes:       Vector[Fr],
  private val nodes:    Vector[TreeMap[BigInt, Fr]],
  private val leaves:   TreeMap[BigInt, Fr],
  private val compress: (Fr, Fr) => Fr
) {

  def capacity: BigInt = BigInt(1) << depth
  def root: Fr = node(depth, BigInt(0))

  private def node(level: Int, idx: BigInt): Fr = nodes.lift(level).flatMap(_.get(idx)).getOrElse(zeroHashes(level))

  private def checkPosition(position: BigInt): Either[PoseidonMerkleError, BigInt] =
    PoseidonMerkleTree.placeable(depth, capacity)(position)

  def leafAt(position: BigInt): Either[PoseidonMerkleError, Fr] = checkPosition(position).map(leaves.getOrElse(_, Fr.Zero))

  def insert(position: BigInt, leaf: Fr): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    checkPosition(position).map(placed(_, leaf))

  /**
   * The entries inserted in order (zk.md section 4, "Building"): every position is checked against the capacity first,
   * in order as it is read, the first outside it refused (`Position`) before a later entry is read or any is hashed;
   * then each is inserted.
   */
  def insertAll(entries: Iterable[(BigInt, Fr)]): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    PoseidonMerkleTree.placeableAll(depth, entries).map(placedAll)

  private def placedAll(entries: List[(BigInt, Fr)]): PoseidonMerkleTree = entries.foldLeft(this) { case (t, (p, l)) => t.placed(p, l) }

  /** The tree with `leaf` at `position`, which [[checkPosition]] has passed: `depth` compressions up its path. */
  private def placed(position: BigInt, leaf: Fr): PoseidonMerkleTree = {
    @tailrec def climb(level: Int, idx: BigInt, digest: Fr, acc: Vector[TreeMap[BigInt, Fr]]): Vector[TreeMap[BigInt, Fr]] = {
      val here = acc.lift(level).map(m => if (digest == zeroHashes(level)) m - idx else m.updated(idx, digest))
      val acc1 = here.fold(acc)(acc.updated(level, _))
      if (level == depth) acc1
      else {
        val right = position.testBit(level)
        val sibling = here.flatMap(_.get(if (right) idx - 1 else idx + 1)).getOrElse(zeroHashes(level))
        climb(level + 1, idx >> 1, if (right) compress(sibling, digest) else compress(digest, sibling), acc1)
      }
    }
    new PoseidonMerkleTree(
      depth,
      zeroHashes,
      climb(0, position, leaf, nodes),
      if (leaf == Fr.Zero) leaves - position else leaves.updated(position, leaf),
      compress
    )
  }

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

  def zeroHashes(depth: Int): Vector[Fr] = zeroHashes(depth, Poseidon.compress)

  private def zeroHashes(depth: Int, compress: (Fr, Fr) => Fr): Vector[Fr] =
    (1 to depth).scanLeft(Fr.Zero)((prev, _) => compress(prev, prev)).toVector

  def empty(depth: Int = DefaultDepth): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    empty(depth, Ordering.BigInt, Poseidon.compress)

  /**
   * [[empty]], comparing positions in `positions` and hashing with `compress`: production passes `Ordering.BigInt` and
   * `Poseidon.compress`, and a test counts their calls.
   */
  private[poseidon] def empty(
    depth:     Int,
    positions: Ordering[BigInt],
    compress:  (Fr, Fr) => Fr
  ): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    checkDepth(depth).map(_ =>
      new PoseidonMerkleTree(
        depth,
        zeroHashes(depth, compress),
        Vector.fill(depth + 1)(TreeMap.empty[BigInt, Fr](using positions)),
        TreeMap.empty(using positions),
        compress
      )
    )

  /**
   * The tree of `depth` with `entries` inserted in order (zk.md section 4, "Building"), as [[empty]] then
   * [[PoseidonMerkleTree.insertAll]] build it, but nothing hashed before every check has passed: the depth (`Depth`),
   * then each position in order (`Position`), the first refused before a later entry is read; then the empty
   * subtrees' hashes and each entry's path.
   */
  def fromEntries(depth: Int, entries: Iterable[(BigInt, Fr)]): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    fromEntries(depth, entries, Poseidon.compress)

  /** [[fromEntries]], hashing with `compress`: production passes `Poseidon.compress`, and a test counts its calls. */
  private[poseidon] def fromEntries(
    depth:    Int,
    entries:  Iterable[(BigInt, Fr)],
    compress: (Fr, Fr) => Fr
  ): Either[PoseidonMerkleError, PoseidonMerkleTree] =
    checkDepth(depth)
      .flatMap(_ => placeableAll(depth, entries))
      .flatMap(placed => empty(depth, Ordering.BigInt, compress).map(_.placedAll(placed)))

  private def checkDepth(depth: Int): Either[PoseidonMerkleError, Int] =
    Either.cond(depth >= 1 && depth <= MaxDepth, depth, PoseidonMerkleError.depth(BigInt(depth)))

  /** `position` if it is below `capacity`, `2^depth`, else its refusal (`Position`). */
  private def placeable(depth: Int, capacity: BigInt)(position: BigInt): Either[PoseidonMerkleError, BigInt] =
    Either.cond(position >= 0 && position < capacity, position, PoseidonMerkleError.position(position, depth.toLong))

  /**
   * The entries, in order, once each position is below `2^depth`: read one at a time, each checked as it is read, the
   * first outside refused before a later entry is read.
   */
  private def placeableAll(depth: Int, entries: Iterable[(BigInt, Fr)]): Either[PoseidonMerkleError, List[(BigInt, Fr)]] = {
    val fits = placeable(depth, BigInt(1) << depth)
    @tailrec def read(rest: LazyList[(BigInt, Fr)], acc: List[(BigInt, Fr)]): Either[PoseidonMerkleError, List[(BigInt, Fr)]] =
      rest match {
        case entry #:: more =>
          fits(entry._1) match {
            case Left(refused) => Left(refused)
            case Right(_)      => read(more, entry :: acc)
          }
        // the entries' end: any entry, a null one included, matches the case above
        case _ => Right(acc.reverse)
      }
    read(LazyList.from(entries), Nil)
  }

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
