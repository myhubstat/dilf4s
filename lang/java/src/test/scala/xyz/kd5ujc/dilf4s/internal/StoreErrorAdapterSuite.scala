package xyz.kd5ujc.dilf4s.internal

import xyz.kd5ujc.core.canonical.{CanonicalError, Cbor, DecodeFailure, DecodeReason, Preview}
import xyz.kd5ujc.core.hash.{HashAlgorithm, HashError}
import xyz.kd5ujc.dilf4s.Hashing.Algorithm
import xyz.kd5ujc.dilf4s.error.{
  CanonicalError => JCanonical,
  DecodeFailure => JDecodeFailure,
  DecodeReason => JDecodeReason,
  EncodeError => JEncode,
  HashError => JHash,
  Preview => JPreview,
  StateKeyError => JStateKey,
  StoreError => JStoreError
}
import xyz.kd5ujc.models.codec_errors.StateKeyError
import xyz.kd5ujc.storage.{
  BackendOperation,
  ConfigReason,
  CorruptionReason,
  EncodingReason,
  StoreContext,
  StoreError,
  StoreErrorKind,
  StoredRecord
}

import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/** The Java records mirror the native store errors' typed reasons case for case; only `message()` renders them. */
object StoreErrorAdapterSuite extends SimpleIOSuite {

  private val failure = new RuntimeException("native failure")
  private val short = HashError.InvalidLength(HashAlgorithm.Sha256, 32L, 31L)
  private val jshort = new JHash.InvalidLength(Algorithm.SHA_256, 32L, 31L)
  private val duplicate = CanonicalError.DuplicateKey(Preview.of("a"))
  private val jduplicate = new JCanonical.DuplicateKey(new JPreview("a", 1L, false))
  private val missing = DecodeFailure(Nil, DecodeReason.MissingKey(Preview.of("version")))
  private val jmissing = new JDecodeFailure(java.util.List.of(), new JDecodeReason.MissingKey(new JPreview("version", 7L, false)))

  pureTest("all eight store cases map to their exact Java records") {
    val cases: Vector[(StoreError, JStoreError)] = Vector(
      StoreError.Encoding(StoreContext.Key, EncodingReason.FixedWidth(8, 7)) ->
      new JStoreError.Encoding(JStoreError.Context.KEY, new JStoreError.EncodingReason.FixedWidth(8, 7)),
      StoreError.NotFound(99, Preview.of("ab"))         -> new JStoreError.NotFound(99, new JPreview("ab", 2, false)),
      StoreError.VersionConflict(2, 3)                  -> new JStoreError.VersionConflict(2, 3),
      StoreError.UnknownVersion(4, 3)                   -> new JStoreError.UnknownVersion(4, 3),
      StoreError.Pruned(2, 3)                           -> new JStoreError.Pruned(2, 3),
      StoreError.Backend(BackendOperation.Get, failure) -> new JStoreError.Backend(JStoreError.BackendOperation.Call.GET, failure),
      StoreError.Corrupt(CorruptionReason.Width(StoredRecord.Version, 1, 8)) ->
      new JStoreError.Corrupt(new JStoreError.CorruptionReason.Width(JStoreError.StoredRecord.VERSION, 1, 8)),
      StoreError.InvalidConfig(ConfigReason.ScanChunkSize(0, 1)) ->
      new JStoreError.InvalidConfig(new JStoreError.ConfigReason.ScanChunkSize(0, 1))
    )
    expect
      .same(8, cases.size)
      .and(expect.same(StoreErrorKind.values.toVector, cases.map(_._1.kind)))
      .and(expect.same(cases.map(_._2), cases.map(c => Errors.storeError(c._1))))
      .and(expect.same(JStoreError.Kind.values.toVector, cases.map(_._2.kind)))
  }

  pureTest("every store context and encoding reason maps to its exact Java mirror, its causes typed") {
    val contexts: Vector[(StoreContext, JStoreError.Context)] = Vector(
      StoreContext.Key            -> JStoreError.Context.KEY,
      StoreContext.Value          -> JStoreError.Context.VALUE,
      StoreContext.Namespace      -> JStoreError.Context.NAMESPACE,
      StoreContext.StateKey       -> JStoreError.Context.STATE_KEY,
      StoreContext.VersionRecord  -> JStoreError.Context.VERSION_RECORD,
      StoreContext.TrieNode       -> JStoreError.Context.TRIE_NODE,
      StoreContext.MerkleLogState -> JStoreError.Context.MERKLE_LOG_STATE
    )
    val reasons: Vector[(EncodingReason, JStoreError.EncodingReason)] = Vector(
      EncodingReason.FixedWidth(8, 7)                      -> new JStoreError.EncodingReason.FixedWidth(8, 7),
      EncodingReason.InvalidUtf8                           -> new JStoreError.EncodingReason.InvalidUtf8(),
      EncodingReason.UnterminatedComponent                 -> new JStoreError.EncodingReason.UnterminatedComponent(),
      EncodingReason.InvalidEscape                         -> new JStoreError.EncodingReason.InvalidEscape(),
      EncodingReason.Canonical(duplicate)                  -> new JStoreError.EncodingReason.Canonical(jduplicate),
      EncodingReason.Decode(missing)                       -> new JStoreError.EncodingReason.Decode(jmissing),
      EncodingReason.Hash(short)                           -> new JStoreError.EncodingReason.Hash(jshort),
      EncodingReason.EncodedSize(Cbor.TooLarge(1024))      -> new JStoreError.EncodingReason.EncodedSize(new JEncode.TooLarge(1024)),
      EncodingReason.StateKey(StateKeyError.TooLong(256L)) -> new JStoreError.EncodingReason.StateKey(new JStateKey.TooLong(256L)),
      EncodingReason.NamespaceCharacters(300, 255)         -> new JStoreError.EncodingReason.NamespaceCharacters(300, 255),
      EncodingReason.NamespaceBytes(Preview.of(""), 1, 255) ->
      new JStoreError.EncodingReason.NamespaceBytes(new JPreview("", 0L, false), 1, 255)
    )
    val causeFree = reasons.take(4) ++ Vector(reasons(5), reasons(7), reasons(9), reasons(10))
    expect
      .same(StoreContext.values.toVector, contexts.map(_._1))
      .and(expect.same(JStoreError.Context.values.toVector, contexts.map(_._2)))
      .and(expect.same(contexts.map(_._1.label), contexts.map(_._2.label)))
      .and(
        expect.same(
          contexts.map(c => new JStoreError.Encoding(c._2, new JStoreError.EncodingReason.InvalidUtf8())),
          contexts.map(c => Errors.storeError(StoreError.Encoding(c._1, EncodingReason.InvalidUtf8)))
        )
      )
      .and(expect.same((0 until 11).toVector, reasons.map(_._1.ordinal)))
      .and(
        expect.same(
          reasons.map(r => new JStoreError.Encoding(JStoreError.Context.VALUE, r._2)),
          reasons.map(r => Errors.storeError(StoreError.Encoding(StoreContext.Value, r._1)))
        )
      )
      .and(expect.same(causeFree.map(_._1.message), causeFree.map(_._2.message)))
  }

  pureTest("every stored record and corruption reason maps to its exact Java mirror, digests as hex") {
    val records: Vector[(StoredRecord, JStoreError.StoredRecord)] = Vector(
      StoredRecord.Version      -> JStoreError.StoredRecord.VERSION,
      StoredRecord.TrieState    -> JStoreError.StoredRecord.TRIE_STATE,
      StoredRecord.VersionIndex -> JStoreError.StoredRecord.VERSION_INDEX
    )
    val reasons: Vector[(CorruptionReason, JStoreError.CorruptionReason)] = Vector(
      CorruptionReason.Width(StoredRecord.TrieState, 3, 9) ->
      new JStoreError.CorruptionReason.Width(JStoreError.StoredRecord.TRIE_STATE, 3, 9),
      CorruptionReason.VersionRecordCount(1, 2) -> new JStoreError.CorruptionReason.VersionRecordCount(1, 2),
      CorruptionReason.Canonical(StoreContext.TrieNode, duplicate) ->
      new JStoreError.CorruptionReason.Canonical(JStoreError.Context.TRIE_NODE, jduplicate),
      CorruptionReason.Decode(StoreContext.VersionRecord, missing) ->
      new JStoreError.CorruptionReason.Decode(JStoreError.Context.VERSION_RECORD, jmissing),
      CorruptionReason.Hash(short)         -> new JStoreError.CorruptionReason.Hash(jshort),
      CorruptionReason.TrieBranchInvariant -> new JStoreError.CorruptionReason.TrieBranchInvariant(),
      CorruptionReason.NodeHashMismatch(ByteVector(0x01, 0x02), ByteVector(0xab)) ->
      new JStoreError.CorruptionReason.NodeHashMismatch("0102", "ab"),
      CorruptionReason.MissingPerfectNode(3, 7L)       -> new JStoreError.CorruptionReason.MissingPerfectNode(3, 7L),
      CorruptionReason.SequenceRecordTooShort(4L, 8L)  -> new JStoreError.CorruptionReason.SequenceRecordTooShort(4L, 8L),
      CorruptionReason.MissingSequenceEntry(5L)        -> new JStoreError.CorruptionReason.MissingSequenceEntry(5L),
      CorruptionReason.MissingHead(6L)                 -> new JStoreError.CorruptionReason.MissingHead(6L),
      CorruptionReason.StoresOutOfStep(1L, 2L, 3L)     -> new JStoreError.CorruptionReason.StoresOutOfStep(1L, 2L, 3L),
      CorruptionReason.IndexOutOfStep(9L, true, false) -> new JStoreError.CorruptionReason.IndexOutOfStep(9L, true, false)
    )
    val causeFree = reasons.take(2) ++ reasons.drop(5) :+ reasons(3)
    expect
      .same(StoredRecord.values.toVector, records.map(_._1))
      .and(expect.same(JStoreError.StoredRecord.values.toVector, records.map(_._2)))
      .and(expect.same(records.map(_._1.label), records.map(_._2.label)))
      .and(
        expect.same(
          records.map(r => new JStoreError.Corrupt(new JStoreError.CorruptionReason.Width(r._2, 0L, 8L))),
          records.map(r => Errors.storeError(StoreError.Corrupt(CorruptionReason.Width(r._1, 0L, 8L))))
        )
      )
      .and(expect.same((0 until 13).toVector, reasons.map(_._1.ordinal)))
      .and(
        expect.same(
          reasons.map(r => new JStoreError.Corrupt(r._2)),
          reasons.map(r => Errors.storeError(StoreError.Corrupt(r._1)))
        )
      )
      .and(expect.same(causeFree.map(_._1.message), causeFree.map(_._2.message)))
  }

  pureTest("a backend failure keeps the backend's exception as its cause and renders it only in message()") {
    val bare = new RuntimeException()
    val path = java.nio.file.Paths.get("/tmp/store")
    val operations: Vector[(BackendOperation, JStoreError.BackendOperation)] = Vector(
      BackendOperation.LoadLibrary -> JStoreError.BackendOperation.Call.LOAD_LIBRARY,
      BackendOperation.Compact     -> JStoreError.BackendOperation.Call.COMPACT,
      BackendOperation.Get         -> JStoreError.BackendOperation.Call.GET,
      BackendOperation.MultiGet    -> JStoreError.BackendOperation.Call.MULTI_GET,
      BackendOperation.BatchPut    -> JStoreError.BackendOperation.Call.BATCH_PUT,
      BackendOperation.BatchDelete -> JStoreError.BackendOperation.Call.BATCH_DELETE,
      BackendOperation.Write       -> JStoreError.BackendOperation.Call.WRITE,
      BackendOperation.Seek        -> JStoreError.BackendOperation.Call.SEEK,
      BackendOperation.Iterate     -> JStoreError.BackendOperation.Call.ITERATE,
      BackendOperation.Status      -> JStoreError.BackendOperation.Call.STATUS,
      BackendOperation.Open(path)  -> new JStoreError.BackendOperation.Open(path)
    )
    val mapped = operations.map(o => Errors.storeError(StoreError.Backend(o._1, failure)))
    val bareBackend = Errors.storeError(StoreError.Backend(BackendOperation.Get, bare))
    expect
      .same(operations.map(o => new JStoreError.Backend(o._2, failure)), mapped)
      .and(expect.same(operations.map(_._1.label), operations.map(_._2.label)))
      .and(expect(mapped.forall { case b: JStoreError.Backend => b.cause eq failure; case _ => false }, "the cause is the same exception"))
      .and(expect.same(new JStoreError.Backend(JStoreError.BackendOperation.Call.GET, bare), bareBackend))
      .and(expect.same(Some("get: native failure"), mapped.lift(2).collect { case b: JStoreError.Backend => b.message }))
      .and(expect.same(Some("get: java.lang.RuntimeException"), Some(bareBackend).collect { case b: JStoreError.Backend => b.message }))
  }

  pureTest("a refused backend setting is its own kind, InvalidConfig, with the setting and both bounds typed in Java") {
    val cases: Vector[(StoreError, JStoreError)] = Vector(
      StoreError.InvalidConfig(ConfigReason.ScanChunkSize(0, 1)) ->
      new JStoreError.InvalidConfig(new JStoreError.ConfigReason.ScanChunkSize(0, 1)),
      StoreError.InvalidConfig(ConfigReason.BlockCacheBytes(-1L, 0L)) ->
      new JStoreError.InvalidConfig(new JStoreError.ConfigReason.BlockCacheBytes(-1L, 0L))
    )
    expect
      .same(Vector(StoreErrorKind.InvalidConfig, StoreErrorKind.InvalidConfig), cases.map(_._1.kind))
      .and(expect.same(cases.map(_._2), cases.map(c => Errors.storeError(c._1))))
      .and(expect.same(Vector(JStoreError.Kind.INVALID_CONFIG, JStoreError.Kind.INVALID_CONFIG), cases.map(_._2.kind)))
      .and(
        expect.same(
          Vector("configure scanChunkSize: 0 is below the minimum 1", "configure blockCacheBytes: -1 is below the minimum 0"),
          cases.collect { case (_, c: JStoreError.InvalidConfig) => c.message }
        )
      )
  }
}
