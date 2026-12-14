package xyz.kd5ujc.accumulators.trie

import cats.effect.Concurrent
import cats.syntax.all._
import cats.{Eval, Parallel}

import scala.collection.immutable.TreeMap

import xyz.kd5ujc.accumulators.ValueCommitment
import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.hash.Digest

import scodec.bits.{BitVector, ByteVector}

/**
 * An immutable authenticated dictionary (docs/specs/trie.md): a binary Patricia Merkle trie in `fixed` or `variable` key
 * mode. Nodes are content-addressed and reference counted, so the map holds exactly the nodes the root reaches. Values
 * live with the caller; the trie commits to their hashes. A snapshot's nodes are a peer's content, so the map is keyed
 * in the digests' byte order and never hashed: O(log n) comparisons per node touched, whatever the digests.
 */
final class Trie[H] private (
  val mode:             KeyMode,
  private val rootHash: Option[Digest[H]],
  private val nodes:    TreeMap[Digest[H], (Node[H], Int)]
)(implicit T: TrieHashing[H]) {

  private type Result[A] = Either[TrieError, A]

  // every map an update builds is keyed in the order this trie's nodes are
  implicit private val order: Ordering[Digest[H]] = nodes.ordering

  def root: Digest[H] = rootHash.getOrElse(T.empty)
  def isEmpty: Boolean = rootHash.isEmpty
  def nodeCount: Int = nodes.size

  /** Every node with its reference count (parents plus one for the root): what a store holding this trie stores. */
  private[trie] def storedNodes: TreeMap[Digest[H], (Node[H], Int)] = nodes
  private[trie] def rootOption: Option[Digest[H]] = rootHash

  private def node(h: Digest[H]): Result[Node[H]] = nodes.get(h).map(_._1).toRight(TrieError.missingNode(h.bytes))

  def get(key: ByteVector): Result[Option[Digest[H]]] =
    mode.path(key).flatMap(p => TrieEngine.get[Result, H](node, rootHash, p))

  def put(key:      ByteVector, valueHash: Digest[H]): Result[Trie[H]] = update(List(key -> Some(valueHash)))
  def putValue(key: ByteVector, value:     ByteVector): Result[Trie[H]] = put(key, T.value(value))

  /** A value committed by its [[ValueCommitment]] bytes, as a JLVM program claims it. */
  def putCanonical(key: ByteVector, value: CanonicalValue): Result[Trie[H]] =
    ValueCommitment.source(value).leftMap(e => TrieError.TooLarge(e.limit)).flatMap(c => put(key, T.valueOf(c)))
  def remove(key: ByteVector): Result[Trie[H]] = update(List(key -> None))

  /** Applies writes in order (`None` deletes) and garbage-collects what the old root no longer shares. */
  def update(ops: List[(ByteVector, Option[Digest[H]])]): Result[Trie[H]] =
    for {
      trieOps <- ops.traverse { case (k, v) => mode.path(k).map(TrieOp(_, v)) }
      delta   <- TrieEngine.apply[Result, H](node, rootHash, trieOps)
      plan    <- RefCounting.plan[Result, H](h => nodes.get(h).asRight, delta, retainNewRoot = true, release = rootHash.toList)
    } yield
      new Trie[H](
        mode,
        delta.root,
        plan.foldLeft(nodes) {
          case (acc, (h, Some(entry))) => acc.updated(h, entry)
          case (acc, (h, None))        => acc.removed(h)
        }
      )

  def prove(
    keys:     List[ByteVector],
    prefixes: List[ByteVector] = Nil,
    ranges:   List[(ByteVector, Option[ByteVector])] = Nil
  ): Result[TrieProof[H]] =
    keys.traverse(mode.path).flatMap { keyPaths =>
      val queries = keyPaths.map(TrieProofs.Key.apply) ++ prefixes.map(p => TrieProofs.Prefix(p.bits)) ++
        ranges.map { case (f, u) => TrieProofs.Range(f.bits, u.map(_.bits)) }
      // a proof no verifier would decode (over ProofInput.MaxProofWeight) is refused here, as TooLarge
      TrieProofs.prove[Result, H](node, rootHash, queries).flatTap(TrieProofs.encode(_))
    }

  /** Every entry in key order. */
  def entries: Result[List[(ByteVector, Digest[H])]] =
    prove(Nil, List(ByteVector.empty)).flatMap(p =>
      TrieProofs
        .verify(mode, root, p)
        .flatMap(_.prefix(BitVector.empty).toRight(TrieError.InvalidProof(TrieError.ProofReason.IncompleteListing)))
        .map(_.map { case (bits, v) => (bits.bytes, v) })
    )

  override def equals(other: Any): Boolean = other match {
    case that: Trie[_] => mode == that.mode && root == that.root
    case _             => false
  }
  override def hashCode: Int = root.hashCode
  override def toString: String = s"Trie($mode, root=${root.hex}, nodes=$nodeCount)"
}

object Trie {
  def empty[H: TrieHashing](mode: KeyMode): Trie[H] = emptyIn[H](mode, Digest.digestOrdering[H])

  /** [[empty]] with its nodes keyed in `order`: the seam through which a test counts the comparisons a trie makes. */
  private[trie] def emptyIn[H: TrieHashing](mode: KeyMode, order: Ordering[Digest[H]]): Trie[H] =
    new Trie[H](mode, None, TreeMap.empty(using order))

  /** Builds a trie from entries in one pass (later duplicates win); equal to inserting them in any order. */
  def fromEntries[H](mode: KeyMode, entries: List[(ByteVector, Digest[H])])(implicit T: TrieHashing[H]): Either[TrieError, Trie[H]] =
    fromEntriesIn(mode, entries, Digest.digestOrdering[H])

  /** [[fromEntries]] with the nodes keyed in `order` (see [[emptyIn]]). */
  private[trie] def fromEntriesIn[H](mode: KeyMode, entries: List[(ByteVector, Digest[H])], order: Ordering[Digest[H]])(
    implicit T: TrieHashing[H]
  ): Either[TrieError, Trie[H]] =
    prepare(mode, entries, PathOrder).map(sorted => assembleBuilt(mode, sorted.headOption.map(_ => Bulk.build[H](sorted, 0L).value), order))

  /**
   * As [[fromEntries]], building the top `parallelDepth` levels of independent subtrees in parallel. The result is
   * identical; only the schedule differs. Each level's effect is built when it runs, never ahead: any `parallelDepth`,
   * over a trie as deep as its keys (a chain of prefixes), keeps the caller's stack flat.
   */
  def fromEntriesPar[F[_]: Concurrent: Parallel, H](mode: KeyMode, entries: List[(ByteVector, Digest[H])], parallelDepth: Int = 4)(
    implicit T: TrieHashing[H]
  ): F[Either[TrieError, Trie[H]]] =
    prepare(mode, entries, PathOrder).traverse { sorted =>
      sorted.headOption
        .traverse(_ => Bulk.buildPar[F, H](sorted, 0L, parallelDepth))
        .map(built => assembleBuilt(mode, built, Digest.digestOrdering[H]))
    }

  /** Bitwise lexicographic order of paths, a proper prefix first, in one scan of their common prefix. */
  private[trie] val PathOrder: Ordering[BitVector] = (a, b) => {
    val c = Bits.commonPrefix(a, b)
    if (c == a.size) java.lang.Long.compare(a.size, b.size) else if (c == b.size) 1 else if (a(c)) 1 else -1
  }

  /**
   * Validates keys, keeps the last value per key, and sorts by path (a prefix sorts before its extensions). Keys may be a
   * peer's (a snapshot's), so paths are only compared in `order` (production passes [[PathOrder]]), never hashed: one
   * stable sort keeps a path's entries in input order, and the last of each run stands. O(n log n) comparisons.
   */
  private[trie] def prepare[H](
    mode:    KeyMode,
    entries: List[(ByteVector, Digest[H])],
    order:   Ordering[BitVector]
  ): Either[TrieError, Vector[(BitVector, Digest[H])]] =
    entries.traverse { case (k, v) => mode.path(k).map(_ -> v) }.map { paths =>
      val sorted = paths.toVector.sortBy(_._1)(using order)
      sorted.zipWithIndex.collect { case (e, i) if sorted.lift(i + 1).forall(n => order.compare(e._1, n._1) != 0) => e }
    }

  /**
   * Every built node is new and has exactly the parents the build gave it, so counts follow from the edges. Identical
   * subtrees share a digest, so the nodes are deduplicated, and the edges counted, in `order`: O(n log n) comparisons.
   */
  private def assembleBuilt[H](mode: KeyMode, built: Option[(Node[H], List[Node[H]])], order: Ordering[Digest[H]])(
    implicit T: TrieHashing[H]
  ): Trie[H] =
    built.fold(emptyIn[H](mode, order)) {
      case (root, nodes) =>
        val unique = nodes.foldLeft(TreeMap.empty[Digest[H], Node[H]](using order))((acc, n) => acc.updated(n.hash, n))
        val edges = root.hash :: unique.valuesIterator.toList.flatMap {
          case b: Node.Branch[H] => b.left.toList ++ b.right.toList
          case _: Node.Leaf[H]   => Nil
        }
        val counts =
          edges.foldLeft(unique.transform((_, n) => (n, 0)))((acc, h) => acc.get(h).fold(acc) { case (n, c) => acc.updated(h, (n, c + 1)) })
        new Trie[H](mode, Some(root.hash), counts)
    }

  private object Bulk {

    /** One subtree of sorted, distinct paths that all share their first `offset` bits. */
    private def split[H](entries: Vector[(scodec.bits.BitVector, Digest[H])], offset: Long) = {
      val (firstPath, lastPath) = (entries(0)._1.drop(offset), entries(entries.size - 1)._1.drop(offset))
      val c = Bits.commonPrefix(firstPath, lastPath)
      val segment = firstPath.take(c)
      val pos = offset + c
      val (here, rest) = entries.partition(_._1.size == pos)
      val (left, right) = rest.partition(e => !e._1(pos))
      (segment, here.headOption.map(_._2), left, right, pos + 1)
    }

    def build[H](entries: Vector[(scodec.bits.BitVector, Digest[H])], offset: Long)(
      implicit T: TrieHashing[H]
    ): Eval[(Node[H], List[Node[H]])] =
      if (entries.size == 1) Eval.now(leaf(entries(0), offset))
      else {
        val (segment, value, left, right, next) = split(entries, offset)
        (
          Option.when(left.nonEmpty)(left).traverse(l => Eval.defer(build(l, next))),
          Option.when(right.nonEmpty)(right).traverse(r => Eval.defer(build(r, next)))
        ).mapN(branch(segment, value, _, _))
      }

    def buildPar[F[_]: Concurrent: Parallel, H](entries: Vector[(scodec.bits.BitVector, Digest[H])], offset: Long, depth: Int)(
      implicit T: TrieHashing[H]
    ): F[(Node[H], List[Node[H]])] =
      if (depth <= 0 || entries.size == 1) Concurrent[F].unit.map(_ => build(entries, offset).value)
      else {
        val (segment, value, left, right, next) = split(entries, offset)
        // each subtree's effect is built as it starts, so the levels nest in the effect's continuations, never on the
        // stack building them
        def later(part: Vector[(scodec.bits.BitVector, Digest[H])]) = Concurrent[F].unit.flatMap(_ => buildPar[F, H](part, next, depth - 1))
        (
          Option.when(left.nonEmpty)(left).traverse(later),
          Option.when(right.nonEmpty)(right).traverse(later)
        ).parMapN(branch(segment, value, _, _))
      }

    private def leaf[H](e: (scodec.bits.BitVector, Digest[H]), offset: Long)(implicit T: TrieHashing[H]): (Node[H], List[Node[H]]) = {
      val l = Node.leaf(e._1.drop(offset), e._2)
      (l, List(l))
    }

    private def branch[H](
      segment: scodec.bits.BitVector,
      value:   Option[Digest[H]],
      l:       Option[(Node[H], List[Node[H]])],
      r:       Option[(Node[H], List[Node[H]])]
    )(implicit T: TrieHashing[H]): (Node[H], List[Node[H]]) = {
      val b = Node.branch(segment, value, l.map(_._1.hash), r.map(_._1.hash))
      (b, b :: (l.toList.flatMap(_._2) ++ r.toList.flatMap(_._2)))
    }
  }
}
