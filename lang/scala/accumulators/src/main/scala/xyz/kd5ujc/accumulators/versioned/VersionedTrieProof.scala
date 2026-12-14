package xyz.kd5ujc.accumulators.versioned

import cats.syntax.all._

import xyz.kd5ujc.accumulators.ProofInput
import xyz.kd5ujc.accumulators.trie.{TrieProof, TrieProofs}
import xyz.kd5ujc.accumulators.versioned.VersionedTrie.Head
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor, Codec, DecodeFailure, SchemaReason}
import xyz.kd5ujc.core.hash.{Digest, HashError, Hasher}
import xyz.kd5ujc.models.{trie => WT, versioned_trie => W}

import scodec.bits.ByteVector

/** A version `u` asked about, and its state root if it was committed (`None` proves it was not). */
final case class At[V, H](version: V, stateRoot: Option[Digest[H]])

/** Which state entries a proof answers: keys, whole namespaces, and key ranges `[from, until)`. */
final case class StateQuery(keys: List[StateKey], namespaces: List[StateNamespace], ranges: List[(StateKey, Option[StateKey])])

object StateQuery {
  def keys(ks:       StateKey*): StateQuery = StateQuery(ks.toList, Nil, Nil)
  def namespaces(ns: StateNamespace*): StateQuery = StateQuery(Nil, ns.toList, Nil)
  def range(from:    StateKey, until: Option[StateKey]): StateQuery = StateQuery(Nil, Nil, List(from -> until))
}

/**
 * A proof against one commitment root (docs/specs/versioned-trie.md §5). `top` binds `head` to the root; `history` is a
 * proof over the head's history root about `at` (or about the head itself); `state` is a proof over the state root of
 * `at` if present, else of the head. Trie proofs carry no keys: the verifier supplies every key, prefix and range.
 */
final case class VersionedTrieProof[V, H](
  head:    Head[V, H],
  top:     TrieProof[H],
  at:      Option[At[V, H]],
  history: Option[TrieProof[H]],
  state:   Option[TrieProof[H]]
)

/** One version's change: the head before it (`None` for the first commit), the head after it, and the writes. */
final case class Delta[V, H](
  parent:  Option[Head[V, H]],
  head:    Head[V, H],
  upserts: List[(StateKey, CanonicalValue)],
  removes: List[StateKey]
)

/** Wire forms through the codecs generated from shared/schemas/versioned-trie.cddl. */
object VersionedTrieWire {

  private def canonical(e: CanonicalError): VersionedTrieError = VersionedTrieError.Malformed(MalformedReason.Canonical(e))
  private def decoded(e:   DecodeFailure): VersionedTrieError = VersionedTrieError.Malformed(MalformedReason.Decode(e))
  private def hashed(e:    HashError): VersionedTrieError = VersionedTrieError.Malformed(MalformedReason.Digest(e))

  private def digest[H: Hasher](b: ByteVector): Either[VersionedTrieError, Digest[H]] = Digest.fromBytes[H](b).leftMap(hashed)

  def head[V, H](h: Head[V, H])(implicit V: VersionKey[V]): Either[VersionedTrieError, W.VersionedTrieHead] =
    V.keyOf(h.version).map(W.VersionedTrieHead(_, h.stateRoot.bytes, h.historyRoot.bytes))

  def fromHead[V, H: Hasher](w: W.VersionedTrieHead)(implicit V: VersionKey[V]): Either[VersionedTrieError, Head[V, H]] =
    (V.decode(w.v), digest[H](w.s), digest[H](w.h)).mapN(Head(_, _, _))

  private def trieProof[H](p: TrieProof[H]): Either[VersionedTrieError, WT.TrieProof] =
    VersionedTrie.trie(TrieProofs.encode(p)).flatMap(WT.TrieProof.codec.decoder.decode(_).leftMap(decoded))

  private def fromTrieProof[H: Hasher](w: WT.TrieProof): Either[VersionedTrieError, TrieProof[H]] =
    WT.TrieProof.codec
      .encodeWithin(w, ProofInput.MaxProofWeight)
      .leftMap(reencoded)
      .flatMap(v => VersionedTrie.trie(TrieProofs.decode[H](v)))

  /**
   * A caller's proof read back to its value: outside the data model is `Malformed` keeping the codec's refusal, and
   * heavier than `ProofInput.MaxProofWeight` is `Malformed`, as [[bounded]] refuses it (a part of a proof it bounded
   * never is).
   */
  private def reencoded(e: Codec.Refusal): VersionedTrieError = e match {
    case c: CanonicalError => canonical(c)
    case t: Cbor.TooLarge  => VersionedTrieError.Malformed(MalformedReason.ProofWeight(t.limit.toLong))
  }

  /**
   * A record no verifier would decode is never produced: it is encoded within `ProofInput.MaxProofWeight`, and one
   * heavier is `TooLarge` with that limit (docs/specs/conformance.md §5), refused before more than it is built.
   */
  private def producible[A](what: LimitSubject)(codec: Codec[A])(a: A): Either[VersionedTrieError, CanonicalValue] =
    codec.encodeWithin(a, ProofInput.MaxProofWeight).leftMap {
      case e: CanonicalError => canonical(e)
      case t: Cbor.TooLarge  => VersionedTrieError.TooLarge(what, t.limit.toLong)
    }

  def encodeProof[V: VersionKey, H](p: VersionedTrieProof[V, H]): Either[VersionedTrieError, CanonicalValue] =
    (
      head(p.head),
      trieProof(p.top),
      p.at.traverse(a => VersionKey[V].keyOf(a.version).map(W.VersionedTrieAt(_, a.stateRoot.map(_.bytes)))),
      p.history.traverse(trieProof),
      p.state.traverse(trieProof)
    ).mapN(W.VersionedTrieProof(_, _, _, _, _))
      .flatMap(producible(LimitSubject.Proof)(W.VersionedTrieProof.codec))

  /** A caller's input heavier than `ProofInput.MaxProofWeight` is `Malformed`, refused before it is decoded. */
  private def bounded(v: CanonicalValue): Either[VersionedTrieError, CanonicalValue] =
    Either.cond(
      v.weight <= ProofInput.MaxProofWeight,
      v,
      VersionedTrieError.Malformed(MalformedReason.ProofWeight(ProofInput.MaxProofWeight))
    )

  def decodeProof[V: VersionKey, H: Hasher](v: CanonicalValue): Either[VersionedTrieError, VersionedTrieProof[V, H]] =
    bounded(v).flatMap(W.VersionedTrieProof.codec.decoder.decode(_).leftMap(decoded)).flatMap { w =>
      (
        fromHead[V, H](w.head),
        fromTrieProof[H](w.top),
        w.at.traverse(a => (VersionKey[V].decode(a.v), a.s.traverse(digest[H])).mapN(At[V, H](_, _))),
        w.history.traverse(fromTrieProof[H]),
        w.state.traverse(fromTrieProof[H])
      ).mapN(VersionedTrieProof(_, _, _, _, _))
    }

  def encodeDelta[V: VersionKey, H](d: Delta[V, H]): Either[VersionedTrieError, CanonicalValue] =
    (d.parent.traverse(head(_)), head(d.head)).tupled.flatTap(_ => deltaFits(d)).flatMap {
      case (parent, h) =>
        producible(LimitSubject.Delta)(W.VersionedTrieDelta.codec)(
          W.VersionedTrieDelta(
            parent,
            h,
            d.upserts.map { case (k, v) => W.VersionedTrieUpsert(k.value, v) }.toVector,
            d.removes.map(_.value).toVector
          )
        )
    }

  /**
   * A delta's writes against the proof weight, in field order, before any is converted: each upsert weighs at least its
   * key's UTF-16 length (no more than its UTF-8 length) and its value's weight, each remove its key's, so a running sum
   * past the limit, found at the first write that passes it with nothing after it read, is the `TooLarge` the encoder
   * would refuse the delta with. The sum stops, deciding nothing past it, after the first upsert whose value the delta
   * would nest past the depth bound (its record, the upserts' array and the delta's own map): the encoder charges that
   * upsert's key and value before it checks a depth, but may refuse it for its depth before any later weight, so the
   * encoder then decides, in its own order.
   */
  private def deltaFits[V, H](d: Delta[V, H]): Either[VersionedTrieError, Unit] = {
    val upserts = d.upserts.iterator.map {
      case (k, v) => (List(k.value.length.toLong, v.weight), v.depth + DeltaNesting > CanonicalValue.MaxDepth)
    }
    val removes = d.removes.iterator.map(k => (List(k.value.length.toLong), false))
    val (shallow, rest) = (upserts ++ removes).span { case (_, deep) => !deep }
    val least = (shallow ++ rest.take(1)).flatMap { case (weights, _) => weights }
    Either.cond(
      least.scanLeft(ProofInput.MaxProofWeight)((left, w) => if (w > left) -1L else left - w).forall(_ >= 0L),
      (),
      VersionedTrieError.TooLarge(LimitSubject.Delta, ProofInput.MaxProofWeight)
    )
  }

  /** The containers a delta holds an upsert's value in: its record, the upserts' array and the delta's map. */
  private val DeltaNesting = 3

  def decodeDelta[V: VersionKey, H: Hasher](v: CanonicalValue): Either[VersionedTrieError, Delta[V, H]] =
    bounded(v).flatMap(W.VersionedTrieDelta.codec.decoder.decode(_).leftMap(decoded)).flatMap { w =>
      def key(s: String) = StateKey.parse(s).leftMap(VersionedTrieError.Key(_))
      (
        w.parent.traverse(fromHead[V, H]),
        fromHead[V, H](w.head),
        w.upserts.toList.traverse(u => key(u.k).map(_ -> u.v)),
        w.removes.toList.traverse(key)
      ).mapN(Delta(_, _, _, _))
    }

  /**
   * A snapshot chunk as canonical CBOR bytes; a chunk over `VersionedTrie.MaxChunkBytes` is refused before it is
   * encoded, by its weight alone when that already passes the limit (as `VersionedTrie.valueBytes` measures a value).
   */
  def encodeChunk[V: VersionKey, H](c: SnapshotChunk[V, H]): Either[VersionedTrieError, ByteVector] = {
    val wire: Either[VersionedTrieError, W.VersionedTrieSnapshotChunk] = c match {
      case SnapshotChunk.Top(h) => head(h).map(W.VersionedTrieSnapshotHead(_))
      case SnapshotChunk.State(es) =>
        counted(es.size) >> W.VersionedTrieSnapshotState(es.map { case (k, v) => W.VersionedTrieUpsert(k.value, v) }).asRight
      case SnapshotChunk.History(vs) =>
        counted(vs.size) >> vs.traverse { case (u, s) => VersionKey[V].keyOf(u).map(W.VersionedTrieVersion(_, s.bytes)) }
          .map(W.VersionedTrieSnapshotHistory(_))
    }
    wire
      .flatMap(
        W.VersionedTrieSnapshotChunk.codec.encodeWithin(_, VersionedTrie.MaxChunkBytes).leftMap {
          case e: CanonicalError => canonical(e)
          case t: Cbor.TooLarge  => VersionedTrieError.TooLarge(LimitSubject.SnapshotChunk, t.limit.toLong)
        }
      )
      .flatMap(Cbor.encodeWithin(_, VersionedTrie.MaxChunkBytes).leftMap(_ => tooLargeChunk))
  }

  /**
   * A state or history chunk's count against the schema's bound, 1 to `VersionedTrie.MaxChunkEntries`, before any of its
   * items is converted: refused as the generated codec refuses the array (`ArrayLength`), so a chunk too long is refused
   * for its count whatever its items hold.
   */
  private def counted(n: Int): Either[VersionedTrieError, Unit] =
    Either.cond(
      n >= 1 && n <= VersionedTrie.MaxChunkEntries,
      (),
      canonical(CanonicalError.TypeMismatch(SchemaReason.ArrayLength(n.toLong, 1, Some(VersionedTrie.MaxChunkEntries))))
    )

  private val tooLargeChunk: VersionedTrieError = VersionedTrieError.TooLarge(LimitSubject.SnapshotChunk, VersionedTrie.MaxChunkBytes)

  /** A snapshot chunk from canonical CBOR, refused by size before it is decoded; order is the reader's to check. */
  def decodeChunk[V: VersionKey, H: Hasher](bytes: ByteVector): Either[VersionedTrieError, SnapshotChunk[V, H]] =
    for {
      _     <- Either.cond(bytes.size <= VersionedTrie.MaxChunkBytes, (), tooLargeChunk)
      value <- Cbor.decode(bytes).leftMap(canonical)
      wire  <- W.VersionedTrieSnapshotChunk.codec.decoder.decode(value).leftMap(decoded)
      chunk <- wire match {
        case W.VersionedTrieSnapshotHead(h) => fromHead[V, H](h).map(SnapshotChunk.Top[V, H](_): SnapshotChunk[V, H])
        case W.VersionedTrieSnapshotState(es) =>
          es.traverse(u => StateKey.parse(u.k).bimap(VersionedTrieError.Key(_), _ -> u.v))
            .map(SnapshotChunk.State[V, H](_): SnapshotChunk[V, H])
        case W.VersionedTrieSnapshotHistory(vs) =>
          vs.traverse(x => (VersionKey[V].decode(x.v), digest[H](x.s)).tupled).map(SnapshotChunk.History[V, H](_): SnapshotChunk[V, H])
      }
    } yield chunk
}
