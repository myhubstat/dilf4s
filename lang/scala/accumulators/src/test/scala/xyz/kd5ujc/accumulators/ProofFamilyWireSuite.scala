package xyz.kd5ujc.accumulators

import scala.compiletime.constValueTuple
import scala.deriving.Mirror

import xyz.kd5ujc.accumulators.merkle.{MerkleError, MerkleHead}
import xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError
import xyz.kd5ujc.accumulators.trie.{KeyMode, TrieError}
import xyz.kd5ujc.accumulators.versioned._
import xyz.kd5ujc.core.canonical.{CanonicalError, DecodeFailure, DecodeReason, Preview, WireProjection}
import xyz.kd5ujc.core.hash.{HashAlgorithm, HashError, PoseidonError}
import xyz.kd5ujc.models.codec_errors.{PathSegment, StateKeyError}
import xyz.kd5ujc.models.{codec_errors => codec, proofs_errors => wire, store_errors => store}
import xyz.kd5ujc.storage.{BackendOperation, StoreError}

import scodec.bits.ByteVector
import weaver.FunSuite

/**
 * The proof families project onto their whole generated wire views (proofs-errors.cddl), with no import: each table
 * lists every native case of a family once, with its wire value, and each wire value round-trips through the family's
 * generated codec. A decoder's refusal, the weight cap's and a canonical one included, is the `Value` it is on the wire.
 */
object ProofFamilyWireSuite extends FunSuite {

  private def project[N, W](n: N)(using p: WireProjection[N, W]): W = p.wire(n)

  private def get[A](e: Either[?, A]): A = e.fold(err => throw new AssertionError(s"expected a value: $err"), identity)

  /** A sum's case names, in declaration order: a table covers a family when its cases name each one. */
  private inline def labels[T](using m: Mirror.SumOf[T]): List[String] =
    constValueTuple[m.MirroredElemLabels].productIterator.map(_.toString).toList

  private def named[A <: Product](as: List[A]): List[String] = as.map(_.productPrefix).distinct

  private val short: HashError = HashError.InvalidLength(HashAlgorithm.Sha256, 32L, 31L)
  private val trailing: CanonicalError = CanonicalError.TrailingBytes(3L)
  private val missing: DecodeFailure = DecodeFailure(List(PathSegment.Index(2L)), DecodeReason.MissingKey(Preview.of("index")))
  private val cap = 16777216L

  private val canonicalValue: codec.DecodeRefusal = codec.DecodeRefusal.Canonical(codec.CanonicalError.TrailingBytes(3L))
  private val missingValue: codec.DecodeRefusal =
    codec.DecodeRefusal.Decode(codec.DecodeReason.MissingKey(Preview.of("index")), Vector(PathSegment.Index(2L)), 1L)
  private val overWeight: codec.DecodeRefusal = codec.DecodeRefusal.Decode(codec.DecodeReason.OverWeight(BigInt(cap)), Vector.empty, 0L)

  test("every Merkle refusal projects whole") {
    val cases: List[(MerkleError, wire.MerkleError)] = List(
      MerkleError.IndexOutOfRange(5L, 3L) -> wire.MerkleError.IndexOutOfRange(5L, 3L),
      MerkleError.InvalidSizes(4L, 2L)    -> wire.MerkleError.InvalidSizes(4L, 2L),
      MerkleError.InvalidProof(MerkleError.ProofReason.PathTooShort(MerkleError.ProofForm.Inclusion)) -> wire.MerkleError.InvalidProof(
        wire.MerkleProofReason.PathTooShort(wire.MerkleProofForm.Inclusion)
      ),
      MerkleError.RootMismatch(ByteVector(1, 2), ByteVector(0xab, 0xcd)) -> wire.MerkleError.RootMismatch("0102", "abcd"),
      MerkleError.Encoding(MerkleError.EncodingReason.Canonical(trailing)) -> wire.MerkleError.Encoding(
        wire.MerkleEncodingReason.Value(canonicalValue)
      ),
      MerkleError.Encoding(MerkleError.EncodingReason.Decode(missing)) -> wire.MerkleError.Encoding(
        wire.MerkleEncodingReason.Value(missingValue)
      ),
      MerkleError.Encoding(MerkleError.EncodingReason.InvalidDigest(MerkleError.DigestSubject.Path(1), short)) -> wire.MerkleError.Encoding(
        wire.MerkleEncodingReason.InvalidDigest(wire.MerkleDigestSubject.Path(1L), short)
      ),
      MerkleError.Encoding(MerkleError.EncodingReason.ProofWeight(cap)) -> wire.MerkleError.Encoding(
        wire.MerkleEncodingReason.Value(overWeight)
      ),
      MerkleError.Encoding(MerkleError.EncodingReason.HeadSize(MerkleHead.OldHead, true, 3L)) -> wire.MerkleError.Encoding(
        wire.MerkleEncodingReason.HeadSize(wire.MerkleHead.OldHead, true, 3L)
      ),
      MerkleError.TooLarge(cap) -> wire.MerkleError.TooLarge(cap)
    )
    val reasons = cases.collect { case (MerkleError.Encoding(r), _) => r }
    expect
      .same(labels[MerkleError], named(cases.map(_._1)))
      .and(expect.same(labels[MerkleError.EncodingReason], named(reasons)))
      .and(expect.same(cases.map(_._2), cases.map(c => project[MerkleError, wire.MerkleError](c._1))))
      .and(
        expect.same(
          cases.map(c => Right(c._2)),
          cases.map(c => wire.MerkleError.codec.encode(c._2).flatMap(wire.MerkleError.codec.decoder.decode))
        )
      )
  }

  test("every trie refusal projects whole") {
    val fixed2 = get(KeyMode.fixed(2))
    val cases: List[(TrieError, wire.TrieError)] = List(
      TrieError.InvalidKey(TrieError.KeyReason.FixedLength(2, 3L)) -> wire.TrieError.InvalidKey(wire.TrieKeyReason.FixedLength(2L, 3L)),
      TrieError.MissingNode(ByteVector(0xfe))                      -> wire.TrieError.MissingNode("fe"),
      TrieError.InvalidNode(TrieError.NodeReason.BranchChildren)   -> wire.TrieError.InvalidNode(wire.TrieNodeReason.BranchChildren),
      TrieError.InvalidProof(TrieError.ProofReason.LeafEnd(9L, fixed2)) -> wire.TrieError.InvalidProof(
        wire.TrieProofReason.LeafEnd(BigInt(9), wire.TrieKeyMode.Fixed(2L))
      ),
      TrieError.RootMismatch(ByteVector(1), ByteVector(2)) -> wire.TrieError.RootMismatch("01", "02"),
      TrieError.Encoding(TrieError.EncodingReason.Canonical(trailing)) -> wire.TrieError.Encoding(
        wire.TrieEncodingReason.Value(canonicalValue)
      ),
      TrieError.Encoding(TrieError.EncodingReason.Decode(missing)) -> wire.TrieError.Encoding(wire.TrieEncodingReason.Value(missingValue)),
      TrieError.Encoding(
        TrieError.EncodingReason.InvalidDigest(TrieError.DigestSubject.Record(4, TrieError.RecordField.StubHash), short)
      ) ->
      wire.TrieError.Encoding(
        wire.TrieEncodingReason.InvalidDigest(wire.TrieDigestSubject.Record(4L, wire.TrieRecordField.StubHash), short)
      ),
      TrieError.Encoding(TrieError.EncodingReason.ProofWeight(cap)) -> wire.TrieError.Encoding(wire.TrieEncodingReason.Value(overWeight)),
      TrieError.Encoding(TrieError.EncodingReason.SegmentLength(9L, 1L)) -> wire.TrieError.Encoding(
        wire.TrieEncodingReason.SegmentLength(BigInt(9), 1L)
      ),
      TrieError.Encoding(TrieError.EncodingReason.SegmentPadding) -> wire.TrieError.Encoding(wire.TrieEncodingReason.SegmentPadding),
      TrieError.Encoding(TrieError.EncodingReason.NullEntryValue) -> wire.TrieError.Encoding(wire.TrieEncodingReason.NullEntryValue),
      TrieError.Encoding(TrieError.EncodingReason.UnfinishedBranches) -> wire.TrieError.Encoding(
        wire.TrieEncodingReason.UnfinishedBranches
      ),
      TrieError.Encoding(TrieError.EncodingReason.TrailingRecords) -> wire.TrieError.Encoding(wire.TrieEncodingReason.TrailingRecords),
      TrieError.Encoding(TrieError.EncodingReason.BranchChildren)  -> wire.TrieError.Encoding(wire.TrieEncodingReason.BranchChildren),
      TrieError.NotCovered(TrieError.Query.Prefix)                 -> wire.TrieError.NotCovered(wire.TrieQuery.Prefix),
      TrieError.TooLarge(cap)                                      -> wire.TrieError.TooLarge(cap)
    )
    val reasons = cases.collect { case (TrieError.Encoding(r), _) => r }
    expect
      .same(labels[TrieError], named(cases.map(_._1)))
      .and(expect.same(labels[TrieError.EncodingReason], named(reasons)))
      .and(expect.same(cases.map(_._2), cases.map(c => project[TrieError, wire.TrieError](c._1))))
      .and(
        expect.same(
          cases.map(c => Right(c._2)),
          cases.map(c => wire.TrieError.codec.encode(c._2).flatMap(wire.TrieError.codec.decoder.decode))
        )
      )
  }

  test("every Poseidon Merkle refusal projects whole") {
    val element = PoseidonError.NonCanonical(true, 255L)
    val cases: List[(PoseidonMerkleError, wire.PoseidonMerkleError)] = List(
      PoseidonMerkleError.Position(false, 3L, 2L) -> wire.PoseidonMerkleError.Position(false, 3L, 2L),
      PoseidonMerkleError.Position(true, 1L, 2L)  -> wire.PoseidonMerkleError.Position(true, 1L, 2L),
      PoseidonMerkleError.Depth(true, 1L)         -> wire.PoseidonMerkleError.Depth(true, 1L),
      PoseidonMerkleError.Depth(false, 101L)      -> wire.PoseidonMerkleError.Depth(false, 101L),
      PoseidonMerkleError.OccupiedPosition(2L)    -> wire.PoseidonMerkleError.OccupiedPosition(2L),
      PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.Canonical(trailing)) -> wire.PoseidonMerkleError.Encoding(
        wire.PoseidonEncodingReason.Value(canonicalValue)
      ),
      PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.Decode(missing)) -> wire.PoseidonMerkleError.Encoding(
        wire.PoseidonEncodingReason.Value(missingValue)
      ),
      PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.ProofWeight(cap)) -> wire.PoseidonMerkleError.Encoding(
        wire.PoseidonEncodingReason.Value(overWeight)
      ),
      PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.Element(PoseidonMerkleError.ElementSubject.Sibling(0), element)) ->
      wire.PoseidonMerkleError.Encoding(wire.PoseidonEncodingReason.Element(wire.PoseidonElementSubject.Sibling(0L), element)),
      PoseidonMerkleError.DepthMismatch(2L, 3L) -> wire.PoseidonMerkleError.DepthMismatch(2L, 3L)
    )
    val reasons = cases.collect { case (PoseidonMerkleError.Encoding(r), _) => r }
    expect
      .same(labels[PoseidonMerkleError], named(cases.map(_._1)))
      .and(expect.same(labels[PoseidonMerkleError.EncodingReason], named(reasons)))
      .and(expect.same(cases.map(_._2), cases.map(c => project[PoseidonMerkleError, wire.PoseidonMerkleError](c._1))))
      .and(
        expect.same(
          cases.map(c => Right(c._2)),
          cases.map(c => wire.PoseidonMerkleError.codec.encode(c._2).flatMap(wire.PoseidonMerkleError.codec.decoder.decode))
        )
      )
  }

  test("every versioned-trie refusal projects whole, a wrapped store or trie refusal through its own family") {
    val a = Preview.of("a/1")
    val k1 = ByteVector(0, 1)
    val k2 = ByteVector(0, 2)
    val root = ByteVector.fill(32)(7)
    val rootHex = "07" * 32
    val malformed: List[(MalformedReason, wire.VtMalformedReason)] = List(
      MalformedReason.Canonical(trailing)                    -> wire.VtMalformedReason.Value(canonicalValue),
      MalformedReason.Decode(missing)                        -> wire.VtMalformedReason.Value(missingValue),
      MalformedReason.Digest(short, DigestSubject.StateRoot) -> wire.VtMalformedReason.InvalidDigest(wire.VtDigestSubject.StateRoot, short),
      MalformedReason.ProofWeight(cap)                       -> wire.VtMalformedReason.Value(overWeight),
      MalformedReason.MissingProof(ProofPart.History)        -> wire.VtMalformedReason.MissingProof(wire.VtProofPart.History),
      MalformedReason.WrongTopSlot(VtTopSlot.HistoryRoot)    -> wire.VtMalformedReason.WrongTopSlot(wire.VtTopSlot.HistoryRoot),
      MalformedReason.MissingVersion                         -> wire.VtMalformedReason.MissingVersion,
      MalformedReason.InvalidHeadHistory                     -> wire.VtMalformedReason.InvalidHeadHistory,
      MalformedReason.HistoricalProofForCurrent              -> wire.VtMalformedReason.HistoricalProofForCurrent,
      MalformedReason.MissingAsOfStateRoot                   -> wire.VtMalformedReason.MissingAsOfStateRoot,
      MalformedReason.WriteRemoveOverlap                     -> wire.VtMalformedReason.WriteRemoveOverlap,
      MalformedReason.DuplicateWrite                         -> wire.VtMalformedReason.DuplicateWrite,
      MalformedReason.VersionMismatch(k1, k2)                -> wire.VtMalformedReason.VersionMismatch("0001", "0002"),
      MalformedReason.WrongHistoricalStateRoot(k1)           -> wire.VtMalformedReason.WrongHistoricalStateRoot("0001"),
      MalformedReason.CommittedVersionClaimedAbsent(k1)      -> wire.VtMalformedReason.CommittedVersionClaimedAbsent("0001"),
      MalformedReason.AbsentVersionClaimedPresent(k2)        -> wire.VtMalformedReason.AbsentVersionClaimedPresent("0002"),
      MalformedReason.AnswerAfterTarget(k2, k1)              -> wire.VtMalformedReason.AnswerAfterTarget("0002", "0001"),
      MalformedReason.WrongAsOfHistory(k2)                   -> wire.VtMalformedReason.WrongAsOfHistory("0002"),
      MalformedReason.NullUpsert(a)                          -> wire.VtMalformedReason.NullUpsert(a),
      MalformedReason.Snapshot(SnapshotRefusal.VersionAfterHead(k2)) -> wire.VtMalformedReason.Snapshot(
        wire.VtSnapshotRefusal.VersionAfterHead("0002")
      )
    )
    val cases: List[(VersionedTrieError, wire.VersionedTrieError)] = List(
      VersionedTrieError.Key(StateKeyError.InvalidSegment(a, 1L)) -> wire.VersionedTrieError.Key(StateKeyError.InvalidSegment(a, 1L)),
      VersionedTrieError.InvalidVersion(VersionRefusal.ValueRange(-1L, Long.MaxValue)) -> wire.VersionedTrieError.InvalidVersion(
        wire.VersionRefusal.ValueRange(true, 1L, BigInt(Long.MaxValue))
      ),
      VersionedTrieError.Empty                                -> wire.VersionedTrieError.Empty,
      VersionedTrieError.VersionNotIncreasing("0002", "0001") -> wire.VersionedTrieError.VersionNotIncreasing("0002", "0001"),
      VersionedTrieError.VersionConflict(Some("0001"), None)  -> wire.VersionedTrieError.VersionConflict(Some("0001"), None),
      VersionedTrieError.CommitRewrite("0001")                -> wire.VersionedTrieError.CommitRewrite("0001"),
      VersionedTrieError.NotRetained("0001")                  -> wire.VersionedTrieError.NotRetained("0001"),
      VersionedTrieError.UnknownVersion("0002")               -> wire.VersionedTrieError.UnknownVersion("0002"),
      VersionedTrieError.RootMismatch(VtRootComponent.Root, Some(root), Some(root)) -> wire.VersionedTrieError.RootMismatch(
        wire.VtRootComponent.Root,
        Some(wire.TrustedRoot.Digest(rootHex)),
        Some(rootHex)
      ),
      VersionedTrieError.RootMismatch(VtRootComponent.Parent, None, None) -> wire.VersionedTrieError.RootMismatch(
        wire.VtRootComponent.Parent,
        None,
        None
      ),
      VersionedTrieError.NotCovered(ProofQuery.Versions(k1, Some(k2))) -> wire.VersionedTrieError.NotCovered(
        wire.VtProofQuery.Versions("0001", Some("0002"))
      ),
      VersionedTrieError.TooLarge(LimitSubject.StateValue(a), cap) -> wire.VersionedTrieError
        .TooLarge(wire.VtLimitSubject.StateValue(a), cap),
      VersionedTrieError.TooDeep(LimitSubject.Delta, 300L, 256L) -> wire.VersionedTrieError.TooDeep(wire.VtLimitSubject.Delta, 300L, 256L),
      VersionedTrieError.Store(StoreError.Backend(BackendOperation.Get, new RuntimeException("io"))) -> wire.VersionedTrieError.Store(
        store.StoreError.Backend(store.StoreBackendOperation.Get)
      ),
      VersionedTrieError.Trie(TrieError.Encoding(TrieError.EncodingReason.Decode(missing))) -> wire.VersionedTrieError.Trie(
        wire.TrieError.Encoding(wire.TrieEncodingReason.Value(missingValue))
      )
    ) ++ malformed.map { case (n, w) => VersionedTrieError.Malformed(n) -> wire.VersionedTrieError.Malformed(w) }
    expect
      .same(labels[VersionedTrieError].sorted, named(cases.map(_._1)).sorted)
      .and(expect.same(labels[MalformedReason], named(malformed.map(_._1))))
      .and(expect.same(cases.map(_._2), cases.map(c => project[VersionedTrieError, wire.VersionedTrieError](c._1))))
      .and(
        expect.same(
          cases.map(c => Right(c._2)),
          cases.map(c => wire.VersionedTrieError.codec.encode(c._2).flatMap(wire.VersionedTrieError.codec.decoder.decode))
        )
      )
  }
}
