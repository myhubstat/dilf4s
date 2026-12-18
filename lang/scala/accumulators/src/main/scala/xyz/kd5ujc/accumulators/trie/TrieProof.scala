package xyz.kd5ujc.accumulators.trie

import cats.syntax.all._
import cats.{Eval, Monad}

import scala.annotation.tailrec

import xyz.kd5ujc.accumulators.trie.Node.{Branch, Leaf}
import xyz.kd5ujc.accumulators.{ProofInput, ValueCommitment}
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor}
import xyz.kd5ujc.core.hash.{Digest, Hasher}
import xyz.kd5ujc.models.{trie => W}

import scodec.bits.{BitVector, ByteVector}

/** A node of a partial trie (docs/specs/trie.md §4). */
sealed trait ProofNode[H] extends Product with Serializable

object ProofNode {
  final case class Stub[H](hash: Digest[H]) extends ProofNode[H]
  final case class PLeaf[H](segment: BitVector, value: Digest[H]) extends ProofNode[H]
  final case class PBranch[H](segment: BitVector, value: Option[Digest[H]], left: Option[ProofNode[H]], right: Option[ProofNode[H]])
      extends ProofNode[H]
}

/** A partial trie; `None` is the proof of the empty trie. */
final case class TrieProof[H](top: Option[ProofNode[H]])

sealed trait Lookup[+H] extends Product with Serializable

object Lookup {
  final case class Present[H](valueHash: Digest[H]) extends Lookup[H]
  case object Absent extends Lookup[Nothing]

  /** The proof does not reach this key: neither presence nor absence is established. */
  case object NotCovered extends Lookup[Nothing]
}

/** What a partial trie proves, once its root has been checked. */
final class VerifiedProof[H] private[trie] (top: Option[ProofNode[H]]) {

  import ProofNode._

  def lookup(path: BitVector): Lookup[H] = {
    @tailrec
    def go(node: ProofNode[H], remaining: BitVector): Lookup[H] =
      node match {
        case Stub(_)           => Lookup.NotCovered
        case PLeaf(segment, v) => if (segment == remaining) Lookup.Present(v) else Lookup.Absent
        case PBranch(segment, value, left, right) =>
          if (!remaining.startsWith(segment)) Lookup.Absent
          else {
            val rest = remaining.drop(segment.size)
            if (rest.isEmpty) value.fold[Lookup[H]](Lookup.Absent)(Lookup.Present(_))
            else
              ((if (rest.head) right else left): Option[ProofNode[H]]) match {
                case None        => Lookup.Absent
                case Some(child) => go(child, rest.tail)
              }
          }
      }
    top.fold[Lookup[H]](Lookup.Absent)(go(_, path))
  }

  private type Entry = (BitVector, Digest[H])

  /** Paths as pieces, newest first: O(1) to extend, and compared with a claimed key piece by piece. */
  private val piece: (List[BitVector], BitVector) => List[BitVector] = (ps, bits) => if (bits.isEmpty) ps else bits :: ps

  /** Paths as one vector, extended by concatenation, which shares the path above with every key below it. */
  private val joined: (BitVector, BitVector) => BitVector = _ ++ _

  /**
   * Folds `visit` over every entry of the subtree at `start` (whose path is `at`) that `bounds` holds, in key order (a
   * branch's own entry, then its left subtree, then its right); `None` if a stub meets the bounds. A cursor carries
   * where its path stands against each bound, so every node compares only the bits it adds: the walk's work, counted
   * with `visit`'s, is linear in the proof's size, however long the keys and bounds (docs/specs/trie.md §4).
   */
  private def walk[P, S](start: ProofNode[H], at: Cursor[P], bounds: Bounds, grow: (P, BitVector) => P, z: S)(
    visit: (S, Cursor[P], Digest[H]) => (S, Long)
  ): Counted[Option[S]] = {
    def within(s: S, c: Cursor[P], v: Digest[H]): (S, Long) = if (bounds.holds(c)) visit(s, c, v) else (s, 0L)
    @tailrec
    def go(todo: List[(ProofNode[H], Cursor[P])], s: S, steps: Long): Counted[Option[S]] =
      todo match {
        case Nil               => Counted(Some(s), steps)
        case (Stub(_), _) :: _ => Counted(None, steps + 1)
        case (PLeaf(segment, v), c) :: rest =>
          val (seg, f) = Bits.flat(segment)
          val (here, n) = bounds.extend(c, seg, grow)
          val (next, m) = within(s, here, v)
          go(rest, next, steps + f + n + m)
        case (PBranch(segment, value, left, right), c) :: rest =>
          val (seg, f) = Bits.flat(segment)
          val (here, n) = bounds.extend(c, seg, grow)
          val (later, k) = List(left.map(false -> _), right.map(true -> _)).flatten.foldRight((rest, 0L)) {
            case ((bit, child), (todo2, j)) =>
              val (below, i) = bounds.extend(here, BitVector.bit(bit), grow)
              (if (bounds.meets(below)) (child, below) :: todo2 else todo2, i + j)
          }
          val (next, m) = value.fold((s, 0L))(within(s, here, _))
          go(later, next, steps + f + n + k + m)
      }
    go(List(start -> at), z, 0L)
  }

  /** The walk of `[from, until)` from the top: `z` without a walk when no key can lie in it, even under a stub. */
  private def ranged[P, S](from: BitVector, until: Option[BitVector], empty: P, grow: (P, BitVector) => P, z: S)(
    visit: (S, Cursor[P], Digest[H]) => (S, Long)
  ): Counted[Option[S]] = {
    val (bounds, copied) = Bounds.readable(from, until)
    top
      .filter(_ => bounds.meets(Cursor.origin(empty)))
      .fold(Counted(Option(z), 1L))(walk(_, Cursor.origin(empty), bounds, grow, z)(visit))
      .add(copied)
  }

  /**
   * The walk of the subtree holding exactly the keys that start with `p`: `z` if there is none, `None` if a stub lies
   * on the way or under it. Each node on the way compares only its own bits with `p`'s.
   */
  private def prefixed[P, S](prefix: BitVector, empty: P, grow: (P, BitVector) => P, z: S)(
    visit: (S, Cursor[P], Digest[H]) => (S, Long)
  ): Counted[Option[S]] = {
    // read from `p`, flat and cut where no path reaches, against the whole prefix's length
    val (p, copied) = Bits.readable(prefix)
    // the subtree's keys all start with `p`'s first `pos` bits: the walk below needs no bounds
    def under(node: ProofNode[H], pos: Long, steps: Long): Counted[Option[S]] = {
      val (at, n) = Bounds.All.extend(Cursor.origin(empty), p.take(pos), grow)
      walk(node, at, Bounds.All, grow, z)(visit).add(steps + n)
    }
    @tailrec
    def locate(node: ProofNode[H], pos: Long, steps: Long): Counted[Option[S]] =
      node match {
        case Stub(_) => Counted(None, steps + 1)
        case PLeaf(segment, _) =>
          val remaining = prefix.size - pos
          val (seg, f) = Bits.flat(segment)
          val same = Bits.agreeing(seg, 0L, p, pos, seg.size.min(remaining))
          if (same == remaining) under(node, pos, steps + f + same + 1) else Counted(Option(z), steps + f + same + 1)
        case PBranch(segment, _, left, right) =>
          val remaining = prefix.size - pos
          val (seg, f) = Bits.flat(segment)
          val same = Bits.agreeing(seg, 0L, p, pos, seg.size.min(remaining))
          if (same == remaining) under(node, pos, steps + f + same + 1)
          else if (same < seg.size) Counted(Option(z), steps + f + same + 1)
          else {
            val at = pos + seg.size
            ((if (p(at)) right else left): Option[ProofNode[H]]) match {
              case None        => Counted(Option(z), steps + f + same + 2)
              case Some(child) => locate(child, at + 1, steps + f + same + 2)
            }
          }
      }
    top.fold(Counted(Option(z), 1L))(locate(_, 0L, copied))
  }

  private def listed(acc: List[Entry], c: Cursor[BitVector], v: Digest[H]): (List[Entry], Long) = ((c.path, v) :: acc, 1L)

  /** A claimed listing matched entry by entry as the walk reaches each key: the entries still due, while all agree. */
  final private case class Matching(due: List[Entry], equal: Boolean) {
    def verdict: Boolean = equal && due.isEmpty
  }

  /** Compares the claim's next entry with the one reached, only while every earlier one matched, never building it. */
  private def matched(m: Matching, c: Cursor[List[BitVector]], v: Digest[H]): (Matching, Long) =
    m.due match {
      case (k, h) :: rest if m.equal =>
        val (same, n) = Bits.spells(c.path, c.depth, k)
        (Matching(rest, same && h == v), n + 1)
      case _ => (Matching(Nil, equal = false), 1L)
    }

  /**
   * Every `(path, valueHash)` with `from <= path < until` (bitwise order, prefixes first), if no stub meets the range;
   * `None` otherwise. A covered listing is complete, including an empty one. Its keys share the paths above them.
   */
  def range(from: BitVector, until: Option[BitVector]): Option[List[(BitVector, Digest[H])]] =
    ranged(from, until, BitVector.empty, joined, List.empty[Entry])(listed).value.map(_.reverse)

  /**
   * Every `(path, valueHash)` under `prefix`, in key order, if the proof covers the whole subtree; `None` if any part
   * of it is a stub. A covered listing is complete: no key under the prefix can be missing.
   */
  def prefix(prefix: BitVector): Option[List[(BitVector, Digest[H])]] =
    prefixed(prefix, BitVector.empty, joined, List.empty[Entry])(listed).value.map(_.reverse)

  // ---- claims, as the JLVM's trie operations check them (docs/specs/jlvm.md §6): not covered is a typed error

  /** Whether `path` holds the value hash `claim` (`None`: is absent); `NotCovered` if a stub lies on the path. */
  def holds(path: BitVector, claim: Option[Digest[H]]): Either[TrieError, Boolean] =
    lookup(path) match {
      case Lookup.Present(h) => claim.contains(h).asRight
      case Lookup.Absent     => claim.isEmpty.asRight
      case Lookup.NotCovered => TrieError.NotCovered(TrieError.Query.Key).asLeft
    }

  /** Whether `claimed`, in key order, is exactly the listing under `p`; `NotCovered` if a stub lies under it. */
  def listsPrefix(p: BitVector, claimed: List[(BitVector, Digest[H])]): Either[TrieError, Boolean] = checkPrefix(p, claimed).value

  /** Whether `claimed`, in key order, is exactly the listing of `[from, until)`; `NotCovered` if a stub meets it. */
  def listsRange(from: BitVector, until: Option[BitVector], claimed: List[(BitVector, Digest[H])]): Either[TrieError, Boolean] =
    checkRange(from, until, claimed).value

  /**
   * [[listsPrefix]] with its work: the bits compared (with the prefix and with the claim's keys) and the nodes
   * visited, never more than a constant times the proof's bits plus the prefix's and the claim's (docs/specs/trie.md §4).
   */
  private[kd5ujc] def checkPrefix(p: BitVector, claimed: List[(BitVector, Digest[H])]): Counted[Either[TrieError, Boolean]] =
    prefixed(p, List.empty[BitVector], piece, Matching(claimed, equal = true))(matched)
      .map(_.toRight(TrieError.NotCovered(TrieError.Query.Prefix)).map(_.verdict))

  /** [[listsRange]] with its work, bounded as [[checkPrefix]]'s is, by the proof's bits plus the bounds' and the claim's. */
  private[kd5ujc] def checkRange(
    from:    BitVector,
    until:   Option[BitVector],
    claimed: List[(BitVector, Digest[H])]
  ): Counted[Either[TrieError, Boolean]] =
    ranged(from, until, List.empty[BitVector], piece, Matching(claimed, equal = true))(matched)
      .map(_.toRight(TrieError.NotCovered(TrieError.Query.Range)).map(_.verdict))
}

/** A result and the work it took, in steps (bits compared, nodes visited), for tests to bound (docs/specs/trie.md §4). */
final private[kd5ujc] case class Counted[A](value: A, steps: Long) {
  def map[B](f: A => B): Counted[B] = Counted(f(value), steps)
  def add(more: Long): Counted[A] = Counted(value, steps + more)
}

object TrieProofs {

  import ProofNode._

  /** A query: a key path, or a prefix whose whole subtree must be expanded. */
  sealed trait Query extends Product with Serializable
  final case class Key(path: BitVector) extends Query
  final case class Prefix(path: BitVector) extends Query

  /** Every key in `[from, until)`, bitwise order with prefixes first; `None` is unbounded above. */
  final case class Range(from: BitVector, until: Option[BitVector]) extends Query

  /**
   * Builds the partial trie answering `queries` (docs/specs/trie.md §4): every node a query's walk reaches is expanded,
   * and every other node is a stub. A node is expanded by its position, never by its hash, so a sibling identical to a
   * node on a walk stays a stub. The walks run together in one pass from the root, pre-order, each node read once
   * whatever the number of walks that reach it, and the tree is assembled on an explicit stack.
   */
  def prove[F[_]: Monad, H](lookup: Digest[H] => F[Node[H]], root: Option[Digest[H]], queries: List[Query]): F[TrieProof[H]] =
    root.fold(TrieProof[H](None).pure[F]) { r =>
      (((r, settled(queries.flatMap(started)).distinct), List.empty[Frame[H]]))
        .tailRecM[F, ProofNode[H]] {
          case ((hash, Nil), frames) => finish(Stub(hash), frames).pure[F]
          case ((hash, walks), frames) =>
            lookup(hash).map {
              case l: Leaf[H] => finish(PLeaf(l.segment, l.value), frames)
              case b: Branch[H] =>
                val (lefts, rights) = onward(b.segment, walks)
                (b.left.map(_ -> lefts), b.right.map(_ -> rights)) match {
                  case (Some(left), right) => (left, Frame.LeftPending(b.segment, b.value, right) :: frames).asLeft[ProofNode[H]]
                  case (None, Some(right)) => (right, Frame.RightPending[H](b.segment, b.value, None) :: frames).asLeft[ProofNode[H]]
                  case (None, None)        => finish(PBranch(b.segment, b.value, None, None), frames)
                }
            }
        }
        .map(top => TrieProof(Some(top)))
    }

  /** Where one query's walk stands at a node it reaches. */
  sealed private trait Walk extends Product with Serializable

  private object Walk {

    /** A key's walk: the key's bits from the node's segment on. */
    final case class OnKey(rest: BitVector) extends Walk

    /** A prefix's walk down to its subtree: the prefix's bits from the node's segment on. */
    final case class OnPrefix(rest: BitVector) extends Walk

    /** A range's walk: where the node's path stands against the bounds. */
    final case class InRange(bounds: Bounds, at: Cursor[Unit]) extends Walk

    /** Inside a subtree every node of which is expanded: a prefix's, or one a range holds whole. */
    case object Whole extends Walk
  }

  /** A query's walk at the root; none for a range no key can lie in. */
  private def started(q: Query): List[Walk] =
    q match {
      case Key(p)    => List(Walk.OnKey(p))
      case Prefix(p) => List(Walk.OnPrefix(p))
      case Range(from, until) =>
        val (bounds, _) = Bounds.readable(from, until)
        rangeWalk(bounds, Cursor.origin(())).toList
    }

  /**
   * A range's walk at a node: none if no key under it can lie in the range, `Whole` if every one does (the node's path
   * is at or past `from` and, once parted from `until`, below it), so each subtree keeps one walk per range edge in it.
   */
  private def rangeWalk(bounds: Bounds, at: Cursor[Unit]): Option[Walk] = {
    val fromHeld = at.from == Side.Above || (at.from == Side.Along && at.depth >= bounds.from.size)
    if (!bounds.meets(at)) None
    else if (fromHeld && bounds.until.forall(_ => at.until == Side.Below)) Some(Walk.Whole)
    else Some(Walk.InRange(bounds, at))
  }

  /**
   * The walks into one node: `Whole` alone when one expands it all. Repeated queries are dropped once, at the root;
   * below it, distinct walks stay distinct (a key's or a prefix's rest, a range's bounds), and only `Whole` repeats.
   */
  private def settled(walks: List[Walk]): List[Walk] =
    if (walks.contains(Walk.Whole)) List(Walk.Whole) else walks

  /** The bit after `segment` on `rest`, and the bits after that one, if `rest` follows the segment and goes on past it. */
  private def past(segment: BitVector, rest: BitVector): Option[(Boolean, BitVector)] =
    Option.when(rest.startsWith(segment))(rest.drop(segment.size)).flatMap(after => after.headOption.map(_ -> after.tail))

  /** One walk at a branch with `segment`, going on into its left child, its right child, both or neither. */
  private def sides(segment: BitVector, walk: Walk): (Option[Walk], Option[Walk]) = {
    def one(next: Option[(Boolean, Walk)]): (Option[Walk], Option[Walk]) =
      next.fold((Option.empty[Walk], Option.empty[Walk])) { case (bit, w) => if (bit) (None, Some(w)) else (Some(w), None) }
    walk match {
      case Walk.Whole       => (Some(Walk.Whole), Some(Walk.Whole))
      case Walk.OnKey(rest) => one(past(segment, rest).map { case (bit, tail) => bit -> Walk.OnKey(tail) })
      case Walk.OnPrefix(rest) =>
        if (segment.startsWith(rest)) (Some(Walk.Whole), Some(Walk.Whole))
        else one(past(segment, rest).map { case (bit, tail) => bit -> Walk.OnPrefix(tail) })
      case Walk.InRange(bounds, at) =>
        val unit: (Unit, BitVector) => Unit = (_, _) => ()
        val (here, _) = bounds.extend(at, Bits.flat(segment)._1, unit)
        def below(bit: Boolean): Option[Walk] = rangeWalk(bounds, bounds.extend(here, BitVector.bit(bit), unit)._1)
        (below(false), below(true))
    }
  }

  /** The walks that go on into a branch's left child and into its right, each child's settled. */
  private def onward(segment: BitVector, walks: List[Walk]): (List[Walk], List[Walk]) = {
    val (ls, rs) = walks.foldRight((List.empty[Walk], List.empty[Walk])) {
      case (w, (ls, rs)) =>
        val (l, r) = sides(segment, w)
        (l.toList ++ ls, r.toList ++ rs)
    }
    (settled(ls), settled(rs))
  }

  /** A branch being assembled: its left child under way (its right child still to visit), or its right one. */
  sealed private trait Frame[H] extends Product with Serializable

  private object Frame {
    final case class LeftPending[H](segment: BitVector, value: Option[Digest[H]], right: Option[(Digest[H], List[Walk])]) extends Frame[H]
    final case class RightPending[H](segment: BitVector, value: Option[Digest[H]], left: Option[ProofNode[H]]) extends Frame[H]
  }

  /** Gives a finished node to the innermost branch: the next child to visit, or the finished top. */
  @tailrec
  private def finish[H](done: ProofNode[H], frames: List[Frame[H]]): Either[((Digest[H], List[Walk]), List[Frame[H]]), ProofNode[H]] =
    frames match {
      case Nil                                        => done.asRight
      case Frame.LeftPending(s, v, Some(right)) :: up => (right, Frame.RightPending(s, v, Some(done)) :: up).asLeft
      case Frame.LeftPending(s, v, None) :: up        => finish(PBranch(s, v, Some(done), None), up)
      case Frame.RightPending(s, v, left) :: up       => finish(PBranch(s, v, left, Some(done)), up)
    }

  // ---- the JLVM's trie operations over caller values (docs/specs/jlvm.md §6), as the SDKs' trie_verify and
  // trie_prefix_verify: the caller's arguments in order (the root's width, the key or entries, the claims' weight cap)
  // before the proof is decoded, and no claim hashed before every claim is within the cap

  private def claimHash[H](v: CanonicalValue)(implicit T: TrieHashing[H]): Either[TrieError, Digest[H]] =
    ValueCommitment.source(v).bimap(e => TrieError.TooLarge(e.limit), T.valueOf)

  /**
   * The caller's trusted root as a digest: a root of the wrong length is `Encoding`, naming the root, and is refused
   * before any other argument's check and before the proof is decoded (docs/specs/conformance.md, "Decoding order").
   */
  def trustedRoot[H](root: ByteVector)(implicit H: Hasher[H]): Either[TrieError, Digest[H]] =
    Digest
      .fromBytes[H](root)
      .leftMap(e => TrieError.Encoding(TrieError.EncodingReason.InvalidDigest(TrieError.DigestSubject.Root, e)))

  /** A verified proof, or `None` for one of another trie (`false`). */
  private def verifiedOrNone[H](mode: KeyMode, root: Digest[H], proof: CanonicalValue)(
    implicit H: Hasher[H],
    T:          TrieHashing[H]
  ): Either[TrieError, Option[VerifiedProof[H]]] =
    for {
      p <- decode[H](proof)
      v <- verify(mode, root, p) match {
        case Right(v)                           => Option(v).asRight
        case Left(TrieError.RootMismatch(_, _)) => None.asRight
        case Left(other)                        => other.asLeft
      }
    } yield v

  /**
   * `trie_verify`'s own checks of its key and claim: the key's path under the mode, then the claim's weight (`None` or
   * null claims absence and weighs nothing). A binding runs it on a view of the caller's key before it copies the key.
   */
  def claimedKey(mode: KeyMode, key: ByteVector, claim: Option[CanonicalValue]): Either[TrieError, BitVector] =
    mode.path(key).flatTap(_ => ProofInput.claimed(claim.filterNot(_ == CanonicalValue.CNull).toList)(TrieError.TooLarge(_)))

  /** `trie_verify`: whether `key` holds `claim` (`None` or null: is absent). */
  def verifyClaim[H](mode: KeyMode, root: ByteVector, key: ByteVector, claim: Option[CanonicalValue], proof: CanonicalValue)(
    implicit H: Hasher[H],
    T:          TrieHashing[H]
  ): Either[TrieError, Boolean] =
    for {
      r    <- trustedRoot[H](root)
      path <- claimedKey(mode, key, claim)
      present = claim.filterNot(_ == CanonicalValue.CNull)
      verified <- verifiedOrNone(mode, r, proof)
      held     <- verified.fold(false.asRight[TrieError])(v => present.traverse(claimHash[H]).flatMap(v.holds(path, _)))
    } yield held

  /**
   * One claimed entry's own check: its value is not null (`Encoding` `NullEntryValue`), then its key's path under the
   * mode. A binding runs it on a view of each caller key, in order, before it copies that key.
   */
  def claimedPath(mode: KeyMode, key: ByteVector, value: CanonicalValue): Either[TrieError, BitVector] =
    if (value == CanonicalValue.CNull) TrieError.Encoding(TrieError.EncodingReason.NullEntryValue).asLeft
    else mode.path(key)

  /**
   * A claimed listing's entries, in order: each by [[claimedPath]]; then their values' weight together (`TooLarge`).
   * None is hashed here: [[hashedEntries]] hashes them once the proof has verified. A binding that copies each key as
   * it fetches it (after [[claimedPath]] on a view of it, as Java's does) runs this on the copies.
   */
  def claimedEntries(
    mode:    KeyMode,
    entries: List[(ByteVector, CanonicalValue)]
  ): Either[TrieError, List[(BitVector, CanonicalValue)]] =
    for {
      paths <- entries.traverse { case (k, v) => claimedPath(mode, k, v).map(_ -> v) }
      _     <- ProofInput.claimed(entries.map(_._2))(TrieError.TooLarge(_))
    } yield paths

  /** Checked entries hashed, after the proof's weight and structure have passed (cheap checks first). */
  private def hashedEntries[H](checked: List[(BitVector, CanonicalValue)])(
    implicit T: TrieHashing[H]
  ): Either[TrieError, List[(BitVector, Digest[H])]] =
    checked.traverse { case (p, v) => claimHash[H](v).map(p -> _) }

  /**
   * `trie_prefix_verify`: whether `entries`, in key order, are exactly the trie's entries under `prefix`, which is
   * evaluated only to list a verified proof (a binding that copies it there pays nothing for it before a refusal).
   */
  def verifyPrefixClaims[H](
    mode:    KeyMode,
    root:    ByteVector,
    prefix:  => ByteVector,
    entries: List[(ByteVector, CanonicalValue)],
    proof:   CanonicalValue
  )(
    implicit H: Hasher[H],
    T:          TrieHashing[H]
  ): Either[TrieError, Boolean] =
    for {
      r        <- trustedRoot[H](root)
      checked  <- claimedEntries(mode, entries)
      verified <- verifiedOrNone(mode, r, proof)
      listed   <- verified.fold(false.asRight[TrieError])(v => hashedEntries[H](checked).flatMap(v.listsPrefix(prefix.bits, _)))
    } yield listed

  /**
   * `trie_range_verify`: whether `entries`, in key order, are exactly the trie's entries from `from` (inclusive) to
   * `until` (exclusive; `None` is unbounded), checked as [[verifyPrefixClaims]] is: the root, the entries, their weight,
   * then the proof. Nothing refuses the bounds, which are bytes, evaluated only to list a verified proof.
   */
  def verifyRangeClaims[H](
    mode:    KeyMode,
    root:    ByteVector,
    from:    => ByteVector,
    until:   => Option[ByteVector],
    entries: List[(ByteVector, CanonicalValue)],
    proof:   CanonicalValue
  )(
    implicit H: Hasher[H],
    T:          TrieHashing[H]
  ): Either[TrieError, Boolean] =
    for {
      r        <- trustedRoot[H](root)
      checked  <- claimedEntries(mode, entries)
      verified <- verifiedOrNone(mode, r, proof)
      listed <- verified.fold(false.asRight[TrieError])(v =>
        hashedEntries[H](checked).flatMap(v.listsRange(from.bits, until.map(_.bits), _))
      )
    } yield listed

  /** Recomputes the root, enforcing the branch invariant, the mode, and the key-length bound. */
  def verify[H](mode: KeyMode, root: Digest[H], proof: TrieProof[H])(implicit T: TrieHashing[H]): Either[TrieError, VerifiedProof[H]] =
    computedRoot(mode, proof).flatMap(computed =>
      Either.cond(computed == root, new VerifiedProof[H](proof.top), TrieError.rootMismatch(root.bytes, computed.bytes))
    )

  /**
   * The root the partial trie hashes to, after the structural checks of `verify`: what a trusted root must equal. The
   * whole structure is checked ([[structure]]) before any node is hashed ([[hashed]]), as Rust checks it.
   */
  def computedRoot[H](mode: KeyMode, proof: TrieProof[H])(implicit T: TrieHashing[H]): Either[TrieError, Digest[H]] =
    proof.top.fold(T.empty.asRight[TrieError])(top =>
      // one heavier than any decoder accepts (a shared subtree, a lazy segment), refused as decoding would refuse it
      if (withinProofWeight(top)) structure(mode, List(top -> 0L)).map(_ => hashed(top).value)
      else TrieError.Encoding(TrieError.EncodingReason.ProofWeight(ProofInput.MaxProofWeight)).asLeft
    )

  /** Where a segment of `bits` bits starting at `depth` ends, saturated at `Long.MaxValue`. */
  private def endOf(depth: Long, bits: Long): Long = if (bits > Long.MaxValue - depth) Long.MaxValue else depth + bits

  /**
   * What the mode decides (trie.md section 4 step 2), over the whole partial trie: each node in pre-order, `todo` holding
   * the nodes still to check, each with the bit it starts at, so the first node refused is the first in pre-order.
   */
  @tailrec
  private def structure[H](mode: KeyMode, todo: List[(ProofNode[H], Long)]): Either[TrieError, Unit] =
    todo match {
      case Nil                  => ().asRight
      case (Stub(_), _) :: rest => structure(mode, rest)
      // where a segment ends, saturated: a host's lazy BitVector can be Long.MaxValue long, and the sum would wrap past
      // every bound; depth is at most mode.maxBits, and a saturated end passes every mode's longest key
      case (PLeaf(segment, _), depth) :: rest =>
        val bits = endOf(depth, segment.size)
        val lengthOk = mode match {
          case f: KeyMode.Fixed    => bits == f.maxBits
          case v: KeyMode.Variable => bits <= v.maxBits && bits % 8 == 0
        }
        if (lengthOk) structure(mode, rest) else TrieError.InvalidProof(TrieError.ProofReason.LeafEnd(bits, mode)).asLeft
      // a branch's children, then its value, then its depth, as every SDK checks them; then its left subtree, then its right
      case (PBranch(segment, value, left, right), depth) :: rest =>
        val here = endOf(depth, segment.size)
        val children = left.fold(0)(_ => 1) + right.fold(0)(_ => 1)
        if (!Node.validBranch(value, children)) TrieError.InvalidProof(TrieError.ProofReason.BranchChildren).asLeft
        else if (value.isDefined && (!mode.allowsBranchValues || here % 8 != 0 || here > mode.maxBits))
          TrieError.InvalidProof(TrieError.ProofReason.BranchValue(here, mode)).asLeft
        else if (here >= mode.maxBits) TrieError.InvalidProof(TrieError.ProofReason.BranchDepth(here, mode)).asLeft
        else structure(mode, left.map(_ -> (here + 1)).toList ++ right.map(_ -> (here + 1)).toList ++ rest)
    }

  /** The hash of a partial trie [[structure]] has passed (trie.md section 3): post-order, on heap continuations. */
  private def hashed[H](node: ProofNode[H])(implicit T: TrieHashing[H]): Eval[Digest[H]] =
    node match {
      case Stub(h)           => Eval.now(h)
      case PLeaf(segment, v) => Eval.later(T.leaf(segment, v))
      case PBranch(segment, value, left, right) =>
        (left.traverse(c => Eval.defer(hashed(c))), right.traverse(c => Eval.defer(hashed(c)))).mapN(T.branch(segment, value, _, _))
    }

  // ------------------------------------------------------------------ flat encoding (docs/specs/trie.md §5)

  private def wireSegment(bits: BitVector): W.TrieSegment = W.TrieSegment(bits.size, bits.toByteVector)

  /**
   * Pre-order records through the generated codec of shared/schemas/trie.cddl. A proof every verifier would refuse is
   * never emitted: one heavier than `ProofInput.MaxProofWeight` is `TooLarge` (docs/specs/conformance.md §5), from its
   * nodes' weight before its records are built, and from the encoder's budget, that limit, as they are encoded.
   */
  def encode[H](proof: TrieProof[H]): Either[TrieError, CanonicalValue] =
    Either
      .cond(proof.top.forall(withinProofWeight), (), TrieError.TooLarge(ProofInput.MaxProofWeight))
      .flatMap(_ =>
        W.TrieProof.codec
          .encodeWithin(proof.top.fold(Vector.empty[W.TrieRecord])(t => records(List(t), Nil).toVector), ProofInput.MaxProofWeight)
          .leftMap {
            case e: CanonicalError => TrieError.Encoding(TrieError.EncodingReason.Canonical(e))
            case t: Cbor.TooLarge  => TrieError.TooLarge(t.limit.toLong)
          }
      )

  /**
   * Whether the flat encoding of the proof under `top` weighs at most `MaxProofWeight`: its exact weight
   * ([[wireWeight]]), counted only as far as the limit, so O(min(nodes, MaxProofWeight)) and nothing is built. A proof
   * built in memory can share a subtree (`[x, x]` nested `k` deep is `2^k` records) or hold a host's lazy segment of any
   * length; either is refused before a record is expanded or a node hashed.
   */
  private def withinProofWeight[H](top: ProofNode[H]): Boolean = wireWeight(top).isDefined

  /**
   * The weight of the flat encoding of the proof under `top` (trie.cddl's `trie-proof`, as `CanonicalValue.weight`
   * counts it), if it is at most `MaxProofWeight`; counting stops past it. A map weighs 1 and each entry its key's
   * (1 and its UTF-8) and its value's; bytes weigh 1 and their length; a version below 2^63 and a children code weigh 1.
   * So a segment of `n` bits weighs `7 + ceil(n / 8)`, a stub `4 + |h|`, a leaf `6 + segment + |v|` and a branch
   * `6 + segment`, and `3 + |v|` more with a value; the array weighs 1 more.
   */
  private[trie] def wireWeight[H](top: ProofNode[H]): Option[Long] = {
    // a segment's bytes, rounded up without overflow, and every sum below the limit plus one record's: under 2^62
    def segment(bits: BitVector): Long = 7L + bits.size / 8 + (if (bits.size % 8 == 0) 0L else 1L)
    @tailrec
    def go(todo: List[ProofNode[H]], spent: Long): Option[Long] =
      if (spent > ProofInput.MaxProofWeight) None
      else
        todo match {
          case Nil                 => Some(spent)
          case Stub(h) :: rest     => go(rest, spent + 4L + h.bytes.size)
          case PLeaf(s, v) :: rest => go(rest, spent + 6L + segment(s) + v.bytes.size)
          case PBranch(s, v, l, r) :: rest =>
            go(l.toList ++ r.toList ++ rest, spent + 6L + segment(s) + v.fold(0L)(d => 3L + d.bytes.size))
        }
    go(List(top), 1L)
  }

  /** The records, pre-order: only of a proof [[withinProofWeight]], so their number and their bytes are bounded. */
  @tailrec
  private def records[H](todo: List[ProofNode[H]], acc: List[W.TrieRecord]): List[W.TrieRecord] =
    todo match {
      case Nil                 => acc.reverse
      case Stub(h) :: rest     => records(rest, W.TrieStub(h.bytes) :: acc)
      case PLeaf(s, v) :: rest => records(rest, W.TrieLeaf(wireSegment(s), v.bytes) :: acc)
      case PBranch(s, v, l, r) :: rest =>
        val children = (l, r) match {
          case (Some(_), Some(_)) => W.TrieChildren.Both
          case (Some(_), None)    => W.TrieChildren.Left
          case _                  => W.TrieChildren.Right
        }
        records(l.toList ++ r.toList ++ rest, W.TrieBranch(wireSegment(s), v.map(_.bytes), children) :: acc)
    }

  /** Pending decoder work: a branch waiting for its children, newest first. */
  final private case class Open[H](
    segment:   BitVector,
    value:     Option[Digest[H]],
    wantLeft:  Boolean,
    wantRight: Boolean,
    left:      Option[ProofNode[H]]
  )

  /**
   * The proof value within `ProofInput.MaxProofWeight`, read from its cached weight: the first step of [[decode]], whose
   * refusal (`Encoding`, `ProofWeight`) it gives. A binding runs it once the caller's own arguments have passed, before
   * it copies a key.
   */
  def boundedProof(value: CanonicalValue): Either[TrieError, CanonicalValue] =
    ProofInput.bounded(value)(limit => TrieError.Encoding(TrieError.EncodingReason.ProofWeight(limit)))

  /**
   * The generated decoder checks each record's shape; this rebuilds the tree and checks the structure. A proof heavier
   * than `ProofInput.MaxProofWeight` is `Encoding` ([[boundedProof]]), refused before it is decoded.
   */
  def decode[H: Hasher](value: CanonicalValue): Either[TrieError, TrieProof[H]] =
    boundedProof(value)
      .flatMap(W.TrieProof.codec.decoder.decode(_).leftMap(e => TrieError.Encoding(TrieError.EncodingReason.Decode(e))))
      .flatMap {
        case rs if rs.isEmpty => TrieProof[H](None).asRight
        case rs               => assembleFlat[H](rs.toList, 0, Nil).map(t => TrieProof(Some(t)))
      }

  @tailrec
  private def assembleFlat[H: Hasher](records: List[W.TrieRecord], index: Int, stack: List[Open[H]]): Either[TrieError, ProofNode[H]] =
    records match {
      case Nil => TrieError.Encoding(TrieError.EncodingReason.UnfinishedBranches).asLeft
      case r :: rest =>
        record[H](r, index) match {
          case Left(e)           => e.asLeft
          case Right(Left(open)) => assembleFlat(rest, index + 1, open :: stack)
          case Right(Right(done)) =>
            attach(done, stack) match {
              case Left(e)             => e.asLeft
              case Right(Right(top))   => Either.cond(rest.isEmpty, top, TrieError.Encoding(TrieError.EncodingReason.TrailingRecords))
              case Right(Left(stack2)) => assembleFlat(rest, index + 1, stack2)
            }
        }
    }

  /** Gives a finished node to the innermost open branch, closing branches that become complete. */
  @tailrec
  private def attach[H](node: ProofNode[H], stack: List[Open[H]]): Either[TrieError, Either[List[Open[H]], ProofNode[H]]] =
    stack match {
      case Nil => node.asRight.asRight
      case o :: rest =>
        if (o.wantLeft && o.left.isEmpty) {
          val filled = o.copy(left = Some(node))
          if (o.wantRight) (filled :: rest).asLeft.asRight else attach(PBranch(o.segment, o.value, Some(node), None), rest)
        } else attach(PBranch(o.segment, o.value, o.left, Some(node)), rest)
    }

  /** One typed record, the `index`th in pre-order: a finished node, or an open branch awaiting children. */
  private def record[H](r: W.TrieRecord, index: Int)(implicit H: Hasher[H]): Either[TrieError, Either[Open[H], ProofNode[H]]] = {
    def digest(field: TrieError.RecordField)(b: scodec.bits.ByteVector): Either[TrieError, Digest[H]] =
      Digest
        .fromBytes[H](b)
        .leftMap(e => TrieError.Encoding(TrieError.EncodingReason.InvalidDigest(TrieError.DigestSubject.Record(index, field), e)))
    r match {
      case W.TrieStub(h) => digest(TrieError.RecordField.StubHash)(h).map(d => Stub(d).asRight)
      case W.TrieLeaf(s, v) =>
        (NodeCodec.fromWire(s), digest(TrieError.RecordField.LeafValue)(v)).mapN((seg, d) => (PLeaf(seg, d): ProofNode[H]).asRight)
      case W.TrieBranch(s, v, c) =>
        val (left, right) = c match {
          case W.TrieChildren.Left  => (true, false)
          case W.TrieChildren.Right => (false, true)
          case W.TrieChildren.Both  => (true, true)
        }
        (NodeCodec.fromWire(s), v.traverse(digest(TrieError.RecordField.BranchValue))).tupled.flatMap {
          case (seg, value) =>
            Either.cond(
              Node.validBranch(value, (if (left) 1 else 0) + (if (right) 1 else 0)),
              Open[H](seg, value, left, right, None).asLeft,
              TrieError.Encoding(TrieError.EncodingReason.BranchChildren)
            )
        }
    }
  }
}
