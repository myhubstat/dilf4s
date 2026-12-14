package xyz.kd5ujc.storage

import java.nio.file.Paths

import scala.compiletime.constValueTuple
import scala.deriving.Mirror

import xyz.kd5ujc.core.canonical.{CanonicalError, Cbor, DecodeFailure, DecodeReason, Preview, WireProjection}
import xyz.kd5ujc.core.hash.{HashAlgorithm, HashError}
import xyz.kd5ujc.models.codec_errors.{PathSegment, StateKeyError}
import xyz.kd5ujc.models.{codec_errors => codec, store_errors => wire}
import xyz.kd5ujc.storage.StoreWire.given

import scodec.bits.ByteVector
import weaver.FunSuite

/**
 * The store's typed reasons project onto their generated wire views (store-errors.cddl), case by case: an open's path
 * stays native, and a configuration refusal is its own kind.
 */
object StoreWireSuite extends FunSuite {

  private def project[N, W](n: N)(using p: WireProjection[N, W]): W = p.wire(n)

  /** A sum's case names, in declaration order: a table covers a family when its cases name each one. */
  private inline def labels[T](using m: Mirror.SumOf[T]): List[String] =
    constValueTuple[m.MirroredElemLabels].productIterator.map(_.toString).toList

  private def named[A <: Product](as: List[A]): List[String] = as.map(_.productPrefix).distinct

  test("a store's contexts, operations, records and settings project case by case") {
    val contexts: List[(StoreContext, wire.StoreContext)] = List(
      StoreContext.Key            -> wire.StoreContext.Key,
      StoreContext.Value          -> wire.StoreContext.Value,
      StoreContext.Namespace      -> wire.StoreContext.Namespace,
      StoreContext.StateKey       -> wire.StoreContext.StateKey,
      StoreContext.VersionRecord  -> wire.StoreContext.VersionRecord,
      StoreContext.TrieNode       -> wire.StoreContext.TrieNode,
      StoreContext.MerkleLogState -> wire.StoreContext.MerkleLogState
    )
    val operations: List[(BackendOperation, wire.StoreBackendOperation)] = List(
      BackendOperation.LoadLibrary             -> wire.StoreBackendOperation.LoadLibrary,
      BackendOperation.Open(Paths.get("/tmp")) -> wire.StoreBackendOperation.Open,
      BackendOperation.Compact                 -> wire.StoreBackendOperation.Compact,
      BackendOperation.Get                     -> wire.StoreBackendOperation.Get,
      BackendOperation.MultiGet                -> wire.StoreBackendOperation.MultiGet,
      BackendOperation.BatchPut                -> wire.StoreBackendOperation.BatchPut,
      BackendOperation.BatchDelete             -> wire.StoreBackendOperation.BatchDelete,
      BackendOperation.Write                   -> wire.StoreBackendOperation.Write,
      BackendOperation.Seek                    -> wire.StoreBackendOperation.Seek,
      BackendOperation.Iterate                 -> wire.StoreBackendOperation.Iterate,
      BackendOperation.Status                  -> wire.StoreBackendOperation.Status
    )
    val records: List[(StoredRecord, wire.StoreRecord)] = List(
      StoredRecord.Version      -> wire.StoreRecord.Version,
      StoredRecord.TrieState    -> wire.StoreRecord.TrieState,
      StoredRecord.VersionIndex -> wire.StoreRecord.VersionIndex
    )
    val settings: List[(ConfigReason, wire.StoreConfigReason)] = List(
      ConfigReason.ScanChunkSize(0, 1)      -> wire.StoreConfigReason.ScanChunkSize(0, 1),
      ConfigReason.BlockCacheBytes(-1L, 0L) -> wire.StoreConfigReason.BlockCacheBytes(-1L, 0L)
    )
    expect
      .same(StoreContext.values.length, contexts.size)
      .and(expect.same(contexts.map(_._2), contexts.map(c => project[StoreContext, wire.StoreContext](c._1))))
      .and(
        expect
          .same(wire.StoreBackendOperation.values.toList, operations.map(o => project[BackendOperation, wire.StoreBackendOperation](o._1)))
      )
      .and(expect.same(StoredRecord.values.length, records.size))
      .and(expect.same(records.map(_._2), records.map(r => project[StoredRecord, wire.StoreRecord](r._1))))
      .and(expect.same(settings.map(_._2), settings.map(s => project[ConfigReason, wire.StoreConfigReason](s._1))))
      .and(
        expect.same(
          settings.map(s => Right(s._2)),
          settings.map(s => wire.StoreConfigReason.codec.encode(s._2).flatMap(wire.StoreConfigReason.codec.decoder.decode))
        )
      )
  }

  test("a configuration refusal is its own kind, not a backend's") {
    expect.same(StoreErrorKind.InvalidConfig, StoreError.InvalidConfig(ConfigReason.ScanChunkSize(0, 1)).kind)
  }

  test("every store refusal projects whole: a backend's path and cause stay native, a decoder's refusal is a Value") {
    val short = HashError.InvalidLength(HashAlgorithm.Sha256, 32L, 31L)
    val trailing = CanonicalError.TrailingBytes(3L)
    val missing = DecodeFailure(List(PathSegment.Index(2L)), DecodeReason.MissingKey(Preview.of("index")))
    val canonicalValue = codec.DecodeRefusal.Canonical(codec.CanonicalError.TrailingBytes(3L))
    val missingValue = codec.DecodeRefusal.Decode(codec.DecodeReason.MissingKey(Preview.of("index")), Vector(PathSegment.Index(2L)), 1L)
    val key = Preview.of("a/B")
    val encodings: List[(EncodingReason, wire.StoreEncodingReason)] = List(
      EncodingReason.FixedWidth(8L, 7L)               -> wire.StoreEncodingReason.FixedWidth(8L, 7L),
      EncodingReason.InvalidUtf8                      -> wire.StoreEncodingReason.InvalidUtf8,
      EncodingReason.UnterminatedComponent            -> wire.StoreEncodingReason.UnterminatedComponent,
      EncodingReason.InvalidEscape                    -> wire.StoreEncodingReason.InvalidEscape,
      EncodingReason.Canonical(trailing)              -> wire.StoreEncodingReason.Value(canonicalValue),
      EncodingReason.Decode(missing)                  -> wire.StoreEncodingReason.Value(missingValue),
      EncodingReason.Hash(short)                      -> wire.StoreEncodingReason.Hash(short),
      EncodingReason.EncodedSize(Cbor.TooLarge(1024)) -> wire.StoreEncodingReason.EncodedSize(1024L),
      EncodingReason.StateKey(StateKeyError.InvalidSegment(key, 1L)) -> wire.StoreEncodingReason.StateKey(
        StateKeyError.InvalidSegment(key, 1L)
      ),
      EncodingReason.NamespaceCharacters(300, 254) -> wire.StoreEncodingReason.NamespaceCharacters(300L, 254L),
      EncodingReason.NamespaceBytes(key, 1, 254)   -> wire.StoreEncodingReason.NamespaceBytes(key, 1L, 254L)
    )
    val corruptions: List[(CorruptionReason, wire.StoreCorruptionReason)] = List(
      CorruptionReason.Width(StoredRecord.TrieState, 3L, 8L)   -> wire.StoreCorruptionReason.Width(wire.StoreRecord.TrieState, 3L, 8L),
      CorruptionReason.VersionRecordCount(1, 2)                -> wire.StoreCorruptionReason.VersionRecordCount(1L, 2L),
      CorruptionReason.Canonical(StoreContext.Value, trailing) -> wire.StoreCorruptionReason.Value(wire.StoreContext.Value, canonicalValue),
      CorruptionReason.Decode(StoreContext.TrieNode, missing) -> wire.StoreCorruptionReason.Value(wire.StoreContext.TrieNode, missingValue),
      CorruptionReason.Hash(short)                            -> wire.StoreCorruptionReason.Hash(short),
      CorruptionReason.TrieBranchInvariant                    -> wire.StoreCorruptionReason.TrieBranchInvariant,
      CorruptionReason.NodeHashMismatch(ByteVector(1), ByteVector(0xff)) -> wire.StoreCorruptionReason.NodeHashMismatch("01", "ff"),
      CorruptionReason.MissingPerfectNode(2, 5L)                         -> wire.StoreCorruptionReason.MissingPerfectNode(2L, 5L),
      CorruptionReason.SequenceRecordTooShort(3L, 8L)                    -> wire.StoreCorruptionReason.SequenceRecordTooShort(3L, 8L),
      CorruptionReason.MissingSequenceEntry(4L)                          -> wire.StoreCorruptionReason.MissingSequenceEntry(4L),
      CorruptionReason.MissingHead(4L)                                   -> wire.StoreCorruptionReason.MissingHead(4L),
      CorruptionReason.StoresOutOfStep(1L, 2L, 3L)                       -> wire.StoreCorruptionReason.StoresOutOfStep(1L, 2L, 3L),
      CorruptionReason.IndexOutOfStep(6L, true, false)                   -> wire.StoreCorruptionReason.IndexOutOfStep(6L, true, false)
    )
    val cases: List[(StoreError, wire.StoreError)] = encodings.map {
      case (n, w) => StoreError.Encoding(StoreContext.StateKey, n) -> wire.StoreError.Encoding(wire.StoreContext.StateKey, w)
    } ++ List(
      StoreError.NotFound(40L, Preview.of("0a0b")) -> wire.StoreError.NotFound(40L, Preview.of("0a0b")),
      StoreError.VersionConflict(1L, 2L)           -> wire.StoreError.VersionConflict(1L, 2L),
      StoreError.UnknownVersion(9L, 3L)            -> wire.StoreError.UnknownVersion(9L, 3L),
      StoreError.Pruned(1L, 4L)                    -> wire.StoreError.Pruned(1L, 4L),
      StoreError.Backend(BackendOperation.Open(Paths.get("/tmp/db")), new RuntimeException("locked")) -> wire.StoreError.Backend(
        wire.StoreBackendOperation.Open
      )
    ) ++ corruptions.map { case (n, w) => StoreError.Corrupt(n) -> wire.StoreError.Corrupt(w) } ++ List(
      StoreError.InvalidConfig(ConfigReason.ScanChunkSize(0, 1)) -> wire.StoreError.InvalidConfig(
        wire.StoreConfigReason.ScanChunkSize(0, 1)
      )
    )
    expect
      .same(labels[StoreError].sorted, named(cases.map(_._1)).sorted)
      .and(expect.same(labels[EncodingReason], named(encodings.map(_._1))))
      .and(expect.same(labels[CorruptionReason], named(corruptions.map(_._1))))
      .and(expect.same(cases.map(_._2), cases.map(c => project[StoreError, wire.StoreError](c._1))))
      .and(
        expect.same(
          cases.map(c => Right(c._2)),
          cases.map(c => wire.StoreError.codec.encode(c._2).flatMap(wire.StoreError.codec.decoder.decode))
        )
      )
  }
}
