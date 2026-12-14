package xyz.kd5ujc.dilf4s;

import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import xyz.kd5ujc.dilf4s.error.CanonicalError;
import xyz.kd5ujc.dilf4s.error.DecodeFailure;
import xyz.kd5ujc.dilf4s.error.DecodeReason;
import xyz.kd5ujc.dilf4s.error.HashError;
import xyz.kd5ujc.dilf4s.error.MerkleError;
import xyz.kd5ujc.dilf4s.error.PathSegment;
import xyz.kd5ujc.dilf4s.error.PoseidonError;
import xyz.kd5ujc.dilf4s.error.PoseidonMerkleError;
import xyz.kd5ujc.dilf4s.error.Preview;
import xyz.kd5ujc.dilf4s.error.SchemaReason;
import xyz.kd5ujc.dilf4s.error.StateKeyError;
import xyz.kd5ujc.dilf4s.error.StoreError;
import xyz.kd5ujc.dilf4s.error.TrieError;
import xyz.kd5ujc.dilf4s.error.VersionedTrieError;

/**
 * The binding's proof and store refusals as the shared vectors write them (`proofs-errors.cddl`, `store-errors.cddl`,
 * conformance.md section 2): a map of the kind and each field under its schema key, every integer a {@code Long} (or a
 * {@code BigInteger} past 64 bits), as {@link ErrorWire#plain} reads a row. A decoder's refusal is the schema's
 * {@code decode-refusal}, its path the first 16 steps and its depth the whole; a refusal from the weight cap is
 * {@code OverWeight} at the root. A {@code TypeMismatch} (a null Java argument, no kind of its family's schema) is written
 * as each SDK's refusal of an argument not of its host type ({@link ErrorWire#argumentMismatch}).
 */
final class ProofErrorWire {
  private ProofErrorWire() {}

  /** The most path steps a decode refusal holds (`decode-refusal`'s {@code path}). */
  private static final int MAX_WIRE_PATH = 16;

  private static Map<String, Object> kind(String kind, Object... fields) {
    final Map<String, Object> out = new LinkedHashMap<>();
    out.put("kind", kind);
    for (int i = 0; i < fields.length; i += 2) {
      out.put((String) fields[i], fields[i + 1]);
    }
    return out;
  }

  private static Map<String, Object> with(Map<String, Object> m, String key, Optional<?> value) {
    value.ifPresent(v -> m.put(key, v));
    return m;
  }

  /** An integer as a row reads it: a {@code Long} within 64 bits, a {@code BigInteger} past them. */
  static Object integer(BigInteger n) {
    return n.bitLength() < 64 ? (Object) n.longValueExact() : n;
  }

  private static Map<String, Object> preview(Preview p) {
    return kindless("head", p.head(), "length", p.length());
  }

  private static Map<String, Object> kindless(Object... fields) {
    final Map<String, Object> out = new LinkedHashMap<>();
    for (int i = 0; i < fields.length; i += 2) {
      out.put((String) fields[i], fields[i + 1]);
    }
    return out;
  }

  private static Map<String, Object> argumentMismatch(SchemaReason.ArgumentType reason) {
    return ErrorWire.plainMap(ErrorWire.argumentMismatch(reason));
  }

  // ---------------------------------------------------------------------------------------------- shared reasons

  static Map<String, Object> hash(HashError e) {
    return switch (e) {
      case HashError.InvalidLength x -> kind("InvalidLength", "algorithm", x.algorithm().wire(), "expected", x.expected(), "actual", x.actual());
      case HashError.InvalidHex x -> kind("InvalidHex", "offset", x.offset());
      case HashError.InvalidDomainTag x -> kind("InvalidDomainTag", "tag", preview(x.tag()));
      case HashError.InvalidExpansion x ->
        kind("InvalidExpansion", "refusal", x.refusal().wire(), "algorithm", x.algorithm().wire(), "limit", x.limit());
      case HashError.UnknownAlgorithm x -> kind("UnknownAlgorithm", "name", preview(x.name()));
      case HashError.TypeMismatch x -> argumentMismatch(x.reason());
    };
  }

  static Map<String, Object> stateKey(StateKeyError e) {
    return switch (e) {
      case StateKeyError.Empty x -> kind("Empty");
      case StateKeyError.TooLong x -> kind("TooLong", "limit", x.limit());
      case StateKeyError.NotUtf8 x -> kind("NotUtf8");
      case StateKeyError.TooManySegments x -> kind("TooManySegments", "key", preview(x.key()), "limit", x.limit());
      case StateKeyError.InvalidSegment x -> kind("InvalidSegment", "key", preview(x.key()), "segment", x.segment());
      case StateKeyError.SegmentTooLong x -> kind("SegmentTooLong", "key", preview(x.key()), "segment", x.segment(), "limit", x.limit());
      case StateKeyError.NamespaceFull x -> kind("NamespaceFull", "namespace", preview(x.namespace()));
      case StateKeyError.TypeMismatch x -> argumentMismatch(x.reason());
    };
  }

  static Map<String, Object> poseidon(PoseidonError e) {
    return switch (e) {
      case PoseidonError.InputCount x -> kind("InputCount", "count", x.count(), "max", x.max());
      case PoseidonError.NonCanonical x -> kind("NonCanonical", "negative", x.negative(), "bits", x.bits());
      case PoseidonError.TypeMismatch x -> argumentMismatch(x.reason());
    };
  }

  private static Object canonical(CanonicalError e) {
    return ErrorWire.plain(ErrorWire.canonical(e));
  }

  private static String valueKind(DecodeReason.ValueKind k) {
    return switch (k) {
      case NULL -> "null";
      case BOOL -> "bool";
      case INT -> "int";
      case RATIONAL -> "rational";
      case TEXT -> "text";
      case BYTES -> "bytes";
      case ARRAY -> "array";
      case MAP -> "map";
    };
  }

  private static Map<String, Object> integerBound(SchemaReason.IntegerBound b) {
    return switch (b) {
      case SchemaReason.IntegerBound.Exact x -> kind("Exact", "value", integer(x.value()));
      case SchemaReason.IntegerBound.Wide x -> kind("Wide", "negative", x.negative(), "bits", x.bits());
    };
  }

  private static Map<String, Object> decodeReason(DecodeReason r) {
    return switch (r) {
      case DecodeReason.ExpectedType x ->
        kind("ExpectedType", "expected", x.expected().stream().map(ProofErrorWire::valueKind).toList(), "actual", valueKind(x.actual()));
      case DecodeReason.IntegerRange x ->
        with(with(kind("IntegerRange", "negative", x.negative(), "bits", (long) x.bits()), "lower", x.lower().map(ProofErrorWire::integerBound)), "upper",
          x.upper().map(ProofErrorWire::integerBound));
      case DecodeReason.ByteLength x -> with(kind("ByteLength", "actual", x.actual(), "lower", x.lower()), "upper", boxed(x.upper()));
      case DecodeReason.TextLength x -> with(kind("TextLength", "actual", x.actual(), "lower", (long) x.lower()), "upper", boxed(x.upper()));
      case DecodeReason.ArrayLength x ->
        with(kind("ArrayLength", "actual", (long) x.actual(), "lower", (long) x.lower()), "upper", boxed(x.upper()));
      case DecodeReason.MissingKey x -> kind("MissingKey", "key", preview(x.key()));
      case DecodeReason.UnknownKeys x -> kind("UnknownKeys", "count", (long) x.count(), "first", preview(x.first()));
      case DecodeReason.IntegerLiteral x ->
        kind("IntegerLiteral", "expected", kind("Exact", "value", (long) x.expected()), "negative", x.negative(), "actualBits", (long) x.actualBits());
      case DecodeReason.TextLiteral x -> kind("TextLiteral", "expected", preview(x.expected()), "actual", preview(x.actual()));
      case DecodeReason.PatternMismatch x -> kind("PatternMismatch", "pattern", x.pattern().wire(), "actual", preview(x.actual()));
      case DecodeReason.UnknownTextAlternative x -> kind("UnknownTextAlternative", "actual", preview(x.actual()));
      case DecodeReason.NoMapAlternative x -> kind("NoMapAlternative", "keys", (long) x.keys());
      case DecodeReason.UnknownEnumInteger x ->
        kind("UnknownEnumInteger", "enumName", preview(x.enumName()), "negative", x.negative(), "actualBits", (long) x.actualBits());
      case DecodeReason.InvalidPreview x -> kind("InvalidPreview", "refusal", x.refusal().wire());
      case DecodeReason.Canonical x -> kind("Canonical", "cause", canonical(x.cause()));
      case DecodeReason.Misuse x -> kind("Misuse", "misuse", x.misuse().wire());
    };
  }

  private static Optional<Long> boxed(java.util.OptionalLong n) {
    return n.isPresent() ? Optional.of(n.getAsLong()) : Optional.empty();
  }

  private static Optional<Long> boxed(java.util.OptionalInt n) {
    return n.isPresent() ? Optional.of((long) n.getAsInt()) : Optional.empty();
  }

  private static Map<String, Object> pathSegment(PathSegment s) {
    return switch (s) {
      case PathSegment.Key k -> kind("Key", "key", preview(k.key()));
      case PathSegment.Index i -> kind("Index", "index", i.index());
    };
  }

  /** A decoder's refusal: its reason, its path's first steps, its whole depth. */
  private static Map<String, Object> decode(DecodeFailure f) {
    final List<Object> path = f.path().stream().limit(MAX_WIRE_PATH).map(s -> (Object) pathSegment(s)).toList();
    return kind("Decode", "reason", decodeReason(f.reason()), "path", path, "depth", (long) f.path().size());
  }

  /** Bytes or JSON text that is not canonical, refused before any value is decoded. */
  private static Map<String, Object> notCanonical(CanonicalError e) {
    return kind("Canonical", "cause", canonical(e));
  }

  /** A value heavier than the cap, refused by its weight before it is decoded: at the root, with no path. */
  private static Map<String, Object> overWeight(long limit) {
    return kind("Decode", "reason", kind("OverWeight", "limit", limit), "path", List.of(), "depth", 0L);
  }

  private static Map<String, Object> value(Map<String, Object> cause) {
    return kind("Value", "cause", cause);
  }

  // ---------------------------------------------------------------------------------------------- Merkle

  private static String proofForm(MerkleError.ProofForm f) {
    return switch (f) {
      case INCLUSION -> "inclusion";
      case CONSISTENCY -> "consistency";
    };
  }

  private static Map<String, Object> merkleSubject(MerkleError.DigestSubject s) {
    return switch (s) {
      case MerkleError.DigestSubject.Path x -> kind("Path", "index", (long) x.index());
      case MerkleError.DigestSubject.LeafHashes x -> kind("LeafHashes", "index", (long) x.index());
      case MerkleError.DigestSubject.LeafHash x -> kind("LeafHash");
      case MerkleError.DigestSubject.Root x -> kind("Root");
      case MerkleError.DigestSubject.OldRoot x -> kind("OldRoot");
      case MerkleError.DigestSubject.NewRoot x -> kind("NewRoot");
    };
  }

  static Map<String, Object> merkle(MerkleError e) {
    return switch (e) {
      case MerkleError.IndexOutOfRange x -> kind("IndexOutOfRange", "index", integer(x.index()), "size", integer(x.size()));
      case MerkleError.InvalidSizes x -> kind("InvalidSizes", "oldSize", integer(x.oldSize()), "newSize", integer(x.newSize()));
      case MerkleError.InvalidProof x -> kind("InvalidProof", "reason", switch (x.reason()) {
        case MerkleError.ProofReason.PathTooShort r -> kind("PathTooShort", "proof", proofForm(r.proof()));
        case MerkleError.ProofReason.PathTooLong r -> kind("PathTooLong", "proof", proofForm(r.proof()));
        case MerkleError.ProofReason.EmptyOldTree r -> kind("EmptyOldTree");
        case MerkleError.ProofReason.EqualSizes r -> kind("EqualSizes");
        case MerkleError.ProofReason.EmptyPath r -> kind("EmptyPath");
      });
      case MerkleError.RootMismatch x -> kind("RootMismatch", "expected", x.expected(), "computed", x.computed());
      case MerkleError.Encoding x -> kind("Encoding", "reason", switch (x.reason()) {
        case MerkleError.EncodingReason.Canonical r -> value(notCanonical(r.cause()));
        case MerkleError.EncodingReason.Decode r -> value(decode(r.cause()));
        case MerkleError.EncodingReason.InvalidDigest r -> kind("InvalidDigest", "subject", merkleSubject(r.subject()), "error", hash(r.cause()));
        case MerkleError.EncodingReason.ProofWeight r -> value(overWeight(r.limit()));
        case MerkleError.EncodingReason.HeadSize r ->
          kind("HeadSize", "head", r.head().wire(), "negative", r.negative(), "bits", r.bits());
      });
      case MerkleError.TooLarge x -> kind("TooLarge", "limit", x.limit());
      case MerkleError.TypeMismatch x -> argumentMismatch(x.reason());
    };
  }

  // ---------------------------------------------------------------------------------------------- trie

  private static Map<String, Object> keyMode(TrieError.KeyMode m) {
    return switch (m) {
      case TrieError.KeyMode.Fixed f -> kind("Fixed", "bytes", (long) f.bytes());
      case TrieError.KeyMode.Variable v -> kind("Variable", "maxBytes", (long) v.maxBytes());
    };
  }

  private static String recordField(TrieError.RecordField f) {
    return switch (f) {
      case STUB_HASH -> "stubHash";
      case LEAF_VALUE -> "leafValue";
      case BRANCH_VALUE -> "branchValue";
    };
  }

  private static Map<String, Object> trieSubject(TrieError.DigestSubject s) {
    return switch (s) {
      case TrieError.DigestSubject.Root x -> kind("Root");
      case TrieError.DigestSubject.Record x -> kind("Record", "index", (long) x.index(), "field", recordField(x.field()));
      case TrieError.DigestSubject.ValueHash x -> kind("ValueHash", "index", (long) x.index());
    };
  }

  private static String query(TrieError.Query q) {
    return switch (q) {
      case KEY -> "key";
      case PREFIX -> "prefix";
      case RANGE -> "range";
    };
  }

  private static String nodeReason(TrieError.NodeReason r) {
    return switch (r) {
      case BRANCH_CHILDREN -> "branchChildren";
    };
  }

  static Map<String, Object> trie(TrieError e) {
    return switch (e) {
      case TrieError.InvalidKey x -> kind("InvalidKey", "reason", switch (x.reason()) {
        case TrieError.KeyReason.FixedLength r -> kind("FixedLength", "bytes", (long) r.bytes(), "actual", r.actual());
        case TrieError.KeyReason.VariableLength r -> kind("VariableLength", "maxBytes", (long) r.maxBytes(), "actual", r.actual());
        case TrieError.KeyReason.FixedWidth r -> kind("FixedWidth", "maximum", (long) r.maximum());
        case TrieError.KeyReason.VariableWidth r -> kind("VariableWidth", "maximum", (long) r.maximum());
        case TrieError.KeyReason.StoreMode r -> kind("StoreMode", "store", keyMode(r.store()), "trie", keyMode(r.trie()));
      });
      case TrieError.MissingNode x -> kind("MissingNode", "hash", x.hash());
      case TrieError.InvalidNode x -> kind("InvalidNode", "reason", nodeReason(x.reason()));
      case TrieError.InvalidProof x -> kind("InvalidProof", "reason", switch (x.reason()) {
        case TrieError.ProofReason.LeafEnd r -> kind("LeafEnd", "bit", r.bit(), "mode", keyMode(r.mode()));
        case TrieError.ProofReason.BranchChildren r -> kind("BranchChildren");
        case TrieError.ProofReason.BranchValue r -> kind("BranchValue", "bit", r.bit(), "mode", keyMode(r.mode()));
        case TrieError.ProofReason.BranchDepth r -> kind("BranchDepth", "bit", r.bit(), "mode", keyMode(r.mode()));
        case TrieError.ProofReason.IncompleteListing r -> kind("IncompleteListing");
      });
      case TrieError.RootMismatch x -> kind("RootMismatch", "expected", x.expected(), "computed", x.computed());
      case TrieError.Encoding x -> kind("Encoding", "reason", switch (x.reason()) {
        case TrieError.EncodingReason.Canonical r -> value(notCanonical(r.cause()));
        case TrieError.EncodingReason.Decode r -> value(decode(r.cause()));
        case TrieError.EncodingReason.InvalidDigest r -> kind("InvalidDigest", "subject", trieSubject(r.subject()), "error", hash(r.cause()));
        case TrieError.EncodingReason.ProofWeight r -> value(overWeight(r.limit()));
        case TrieError.EncodingReason.SegmentLength r -> kind("SegmentLength", "bits", r.bits(), "bytes", r.bytes());
        case TrieError.EncodingReason.SegmentPadding r -> kind("SegmentPadding");
        case TrieError.EncodingReason.NullEntryValue r -> kind("NullEntryValue");
        case TrieError.EncodingReason.UnfinishedBranches r -> kind("UnfinishedBranches");
        case TrieError.EncodingReason.TrailingRecords r -> kind("TrailingRecords");
        case TrieError.EncodingReason.BranchChildren r -> kind("BranchChildren");
      });
      case TrieError.NotCovered x -> kind("NotCovered", "query", query(x.query()));
      case TrieError.TooLarge x -> kind("TooLarge", "limit", x.limit());
      case TrieError.TypeMismatch x -> argumentMismatch(x.reason());
    };
  }

  // ---------------------------------------------------------------------------------------------- Poseidon Merkle

  private static Map<String, Object> elementSubject(PoseidonMerkleError.ElementSubject s) {
    return switch (s) {
      case PoseidonMerkleError.ElementSubject.Sibling x -> kind("Sibling", "index", (long) x.index());
      case PoseidonMerkleError.ElementSubject.Leaf x -> kind("Leaf");
      case PoseidonMerkleError.ElementSubject.Root x -> kind("Root");
      case PoseidonMerkleError.ElementSubject.Entry x -> kind("Entry", "index", (long) x.index());
    };
  }

  static Map<String, Object> poseidonMerkle(PoseidonMerkleError e) {
    return switch (e) {
      case PoseidonMerkleError.Position x -> kind("Position", "negative", x.negative(), "positionBits", x.positionBits(), "depth", x.depth());
      case PoseidonMerkleError.Depth x -> kind("Depth", "negative", x.negative(), "depthBits", x.depthBits());
      case PoseidonMerkleError.OccupiedPosition x -> kind("OccupiedPosition", "positionBits", x.positionBits());
      case PoseidonMerkleError.Encoding x -> kind("Encoding", "reason", switch (x.reason()) {
        case PoseidonMerkleError.EncodingReason.Canonical r -> value(notCanonical(r.cause()));
        case PoseidonMerkleError.EncodingReason.Decode r -> value(decode(r.cause()));
        case PoseidonMerkleError.EncodingReason.ProofWeight r -> value(overWeight(r.limit()));
        case PoseidonMerkleError.EncodingReason.Element r -> kind("Element", "subject", elementSubject(r.subject()), "error", poseidon(r.cause()));
      });
      case PoseidonMerkleError.DepthMismatch x -> kind("DepthMismatch", "expected", x.expected(), "actual", x.actual());
      case PoseidonMerkleError.TypeMismatch x -> argumentMismatch(x.reason());
    };
  }

  // ---------------------------------------------------------------------------------------------- versioned trie

  private static String versionKeyFormat(VersionedTrieError.VersionKeyFormat f) {
    return switch (f) {
      case CONFIGURED -> "configured";
      case UNSIGNED_LONG -> "unsignedLong";
      case BYTES -> "bytes";
    };
  }

  private static Map<String, Object> versionRefusal(VersionedTrieError.VersionRefusal r) {
    return switch (r) {
      case VersionedTrieError.VersionRefusal.Width x -> kind("Width", "format", versionKeyFormat(x.format()), "maximum", (long) x.maximum());
      case VersionedTrieError.VersionRefusal.EncodedWidth x -> kind("EncodedWidth", "expected", (long) x.expected(), "actual", x.actual());
      case VersionedTrieError.VersionRefusal.ValueRange x ->
        kind("ValueRange", "negative", x.value() < 0, "bits", (long) BigInteger.valueOf(x.value()).abs().bitLength(), "maximum", x.maximum());
      case VersionedTrieError.VersionRefusal.EncodedRange x ->
        kind("EncodedRange", "bits", (long) new BigInteger(1, V.hex(x.bytes())).bitLength(), "maximum", x.maximum());
    };
  }

  private static String proofPart(VersionedTrieError.ProofPart p) {
    return switch (p) {
      case TOP -> "top";
      case STATE -> "state";
      case HISTORY -> "history";
    };
  }

  private static String topSlot(VersionedTrieError.TopSlot s) {
    return switch (s) {
      case VERSION -> "version";
      case STATE_ROOT -> "stateRoot";
      case HISTORY_ROOT -> "historyRoot";
    };
  }

  private static Map<String, Object> proofQuery(VersionedTrieError.ProofQuery q) {
    return switch (q) {
      case VersionedTrieError.ProofQuery.Key x -> kind("Key", "key", preview(x.key()));
      case VersionedTrieError.ProofQuery.Namespace x -> kind("Namespace", "namespace", preview(x.namespace()));
      case VersionedTrieError.ProofQuery.StateRange x -> with(kind("StateRange", "from", preview(x.from())), "until", x.until().map(ProofErrorWire::preview));
      case VersionedTrieError.ProofQuery.TopSlot x -> kind("TopSlot", "slot", topSlot(x.slot()));
      case VersionedTrieError.ProofQuery.Version x -> kind("Version", "version", x.key());
      case VersionedTrieError.ProofQuery.HistoryFromHead x -> kind("HistoryFromHead");
      case VersionedTrieError.ProofQuery.Versions x -> with(kind("Versions", "from", x.from()), "until", x.until());
      case VersionedTrieError.ProofQuery.HistoryThrough x -> kind("HistoryThrough", "version", x.version());
    };
  }

  private static String snapshotResource(VersionedTrieError.SnapshotResource r) {
    return switch (r) {
      case ITEMS -> "items";
      case BYTES -> "bytes";
    };
  }

  private static Map<String, Object> limitSubject(VersionedTrieError.LimitSubject s) {
    return switch (s) {
      case VersionedTrieError.LimitSubject.Proof x -> kind("Proof");
      case VersionedTrieError.LimitSubject.Delta x -> kind("Delta");
      case VersionedTrieError.LimitSubject.SnapshotChunk x -> kind("SnapshotChunk");
      case VersionedTrieError.LimitSubject.ValueCommitment x -> kind("ValueCommitment");
      case VersionedTrieError.LimitSubject.StateValue x -> kind("StateValue", "key", preview(x.key()));
      case VersionedTrieError.LimitSubject.SnapshotTotal x -> kind("SnapshotTotal", "resource", snapshotResource(x.resource()));
    };
  }

  private static String snapshotPart(VersionedTrieError.SnapshotPart p) {
    return switch (p) {
      case STATE -> "state";
      case HISTORY -> "history";
    };
  }

  private static Map<String, Object> snapshot(VersionedTrieError.SnapshotRefusal r) {
    return switch (r) {
      case VersionedTrieError.SnapshotRefusal.UntrustedHead x -> kind("UntrustedHead");
      case VersionedTrieError.SnapshotRefusal.MissingInitialHead x -> kind("MissingInitialHead");
      case VersionedTrieError.SnapshotRefusal.RepeatedHead x -> kind("RepeatedHead");
      case VersionedTrieError.SnapshotRefusal.AfterHeadVersion x -> kind("AfterHeadVersion");
      case VersionedTrieError.SnapshotRefusal.StateAfterHistory x -> kind("StateAfterHistory");
      case VersionedTrieError.SnapshotRefusal.WrongHeadStateRoot x -> kind("WrongHeadStateRoot");
      case VersionedTrieError.SnapshotRefusal.IncompleteHistory x -> kind("IncompleteHistory");
      case VersionedTrieError.SnapshotRefusal.ChunkSize x ->
        kind("ChunkSize", "part", snapshotPart(x.part()), "actual", (long) x.actual(), "maximum", (long) x.maximum());
      case VersionedTrieError.SnapshotRefusal.NullValue x -> kind("NullValue", "key", preview(x.key()));
      case VersionedTrieError.SnapshotRefusal.KeysOutOfOrder x -> kind("KeysOutOfOrder", "previous", preview(x.previous()), "next", preview(x.next()));
      case VersionedTrieError.SnapshotRefusal.VersionsOutOfOrder x -> kind("VersionsOutOfOrder", "previous", x.previous(), "next", x.next());
      case VersionedTrieError.SnapshotRefusal.VersionAfterHead x -> kind("VersionAfterHead", "version", x.version());
    };
  }

  private static String vtDigestSubject(VersionedTrieError.DigestSubject s) {
    return switch (s) {
      case ENCODED -> "encoded";
      case ROOT -> "root";
      case STATE_ROOT -> "stateRoot";
    };
  }

  private static Map<String, Object> malformed(VersionedTrieError.MalformedReason r) {
    return switch (r) {
      case VersionedTrieError.MalformedReason.Canonical x -> value(notCanonical(x.cause()));
      case VersionedTrieError.MalformedReason.Decode x -> value(decode(x.cause()));
      case VersionedTrieError.MalformedReason.Digest x -> kind("InvalidDigest", "subject", vtDigestSubject(x.subject()), "error", hash(x.cause()));
      case VersionedTrieError.MalformedReason.ProofWeight x -> value(overWeight(x.limit()));
      case VersionedTrieError.MalformedReason.MissingProof x -> kind("MissingProof", "part", proofPart(x.part()));
      case VersionedTrieError.MalformedReason.WrongTopSlot x -> kind("WrongTopSlot", "slot", topSlot(x.slot()));
      case VersionedTrieError.MalformedReason.MissingVersion x -> kind("MissingVersion");
      case VersionedTrieError.MalformedReason.InvalidHeadHistory x -> kind("InvalidHeadHistory");
      case VersionedTrieError.MalformedReason.HistoricalProofForCurrent x -> kind("HistoricalProofForCurrent");
      case VersionedTrieError.MalformedReason.MissingAsOfStateRoot x -> kind("MissingAsOfStateRoot");
      case VersionedTrieError.MalformedReason.WriteRemoveOverlap x -> kind("WriteRemoveOverlap");
      case VersionedTrieError.MalformedReason.DuplicateWrite x -> kind("DuplicateWrite");
      case VersionedTrieError.MalformedReason.VersionMismatch x -> kind("VersionMismatch", "actual", x.actual(), "expected", x.expected());
      case VersionedTrieError.MalformedReason.WrongHistoricalStateRoot x -> kind("WrongHistoricalStateRoot", "version", x.version());
      case VersionedTrieError.MalformedReason.CommittedVersionClaimedAbsent x -> kind("CommittedVersionClaimedAbsent", "version", x.version());
      case VersionedTrieError.MalformedReason.AbsentVersionClaimedPresent x -> kind("AbsentVersionClaimedPresent", "version", x.version());
      case VersionedTrieError.MalformedReason.AnswerAfterTarget x -> kind("AnswerAfterTarget", "answer", x.answer(), "target", x.target());
      case VersionedTrieError.MalformedReason.WrongAsOfHistory x -> kind("WrongAsOfHistory", "target", x.target());
      case VersionedTrieError.MalformedReason.NullUpsert x -> kind("NullUpsert", "key", preview(x.key()));
      case VersionedTrieError.MalformedReason.Snapshot x -> kind("Snapshot", "refusal", snapshot(x.cause()));
    };
  }

  static Map<String, Object> versionedTrie(VersionedTrieError e) {
    return switch (e) {
      case VersionedTrieError.Key x -> kind("Key", "error", stateKey(x.error()));
      case VersionedTrieError.InvalidVersion x -> kind("InvalidVersion", "reason", versionRefusal(x.reason()));
      case VersionedTrieError.Empty x -> kind("Empty");
      case VersionedTrieError.VersionNotIncreasing x -> kind("VersionNotIncreasing", "head", x.head(), "next", x.next());
      case VersionedTrieError.VersionConflict x -> with(with(kind("VersionConflict"), "expected", x.expected()), "actual", x.actual());
      case VersionedTrieError.CommitRewrite x -> kind("CommitRewrite", "version", x.version());
      case VersionedTrieError.NotRetained x -> kind("NotRetained", "version", x.version());
      case VersionedTrieError.UnknownVersion x -> kind("UnknownVersion", "version", x.version());
      case VersionedTrieError.RootMismatch x -> with(
        with(kind("RootMismatch", "component", x.component().wire()), "expected", x.expected().map(h -> kind("Digest", "hex", h))),
        "computed", x.computed());
      case VersionedTrieError.NotCovered x -> kind("NotCovered", "query", proofQuery(x.query()));
      case VersionedTrieError.Malformed x -> kind("Malformed", "reason", malformed(x.reason()));
      case VersionedTrieError.TooLarge x -> kind("TooLarge", "subject", limitSubject(x.subject()), "limit", x.limit());
      case VersionedTrieError.TooDeep x -> kind("TooDeep", "subject", limitSubject(x.subject()), "depth", x.depth(), "limit", x.limit());
      case VersionedTrieError.Store x -> kind("Store", "error", store(x.error()));
      case VersionedTrieError.Trie x -> kind("Trie", "error", trie(x.error()));
      case VersionedTrieError.TypeMismatch x -> argumentMismatch(x.reason());
    };
  }

  // ---------------------------------------------------------------------------------------------- store

  private static String context(StoreError.Context c) {
    return switch (c) {
      case KEY -> "key";
      case VALUE -> "value";
      case NAMESPACE -> "namespace";
      case STATE_KEY -> "stateKey";
      case VERSION_RECORD -> "versionRecord";
      case TRIE_NODE -> "trieNode";
      case MERKLE_LOG_STATE -> "merkleLogState";
    };
  }

  private static String storedRecord(StoreError.StoredRecord r) {
    return switch (r) {
      case VERSION -> "version";
      case TRIE_STATE -> "trieState";
      case VERSION_INDEX -> "versionIndex";
    };
  }

  private static String operation(StoreError.BackendOperation o) {
    return switch (o) {
      case StoreError.BackendOperation.Open x -> "open";
      case StoreError.BackendOperation.Call c -> switch (c) {
        case LOAD_LIBRARY -> "loadLibrary";
        case COMPACT -> "compact";
        case GET -> "get";
        case MULTI_GET -> "multiGet";
        case BATCH_PUT -> "batchPut";
        case BATCH_DELETE -> "batchDelete";
        case WRITE -> "write";
        case SEEK -> "seek";
        case ITERATE -> "iterate";
        case STATUS -> "status";
      };
    };
  }

  private static Map<String, Object> storeEncoding(StoreError.EncodingReason r) {
    return switch (r) {
      case StoreError.EncodingReason.FixedWidth x -> kind("FixedWidth", "expected", x.expected(), "actual", x.actual());
      case StoreError.EncodingReason.InvalidUtf8 x -> kind("InvalidUtf8");
      case StoreError.EncodingReason.UnterminatedComponent x -> kind("UnterminatedComponent");
      case StoreError.EncodingReason.InvalidEscape x -> kind("InvalidEscape");
      case StoreError.EncodingReason.Canonical x -> value(notCanonical(x.cause()));
      case StoreError.EncodingReason.Decode x -> value(decode(x.cause()));
      case StoreError.EncodingReason.Hash x -> kind("Hash", "error", hash(x.cause()));
      case StoreError.EncodingReason.EncodedSize x -> kind("EncodedSize", "limit", x.cause().limit());
      case StoreError.EncodingReason.StateKey x -> kind("StateKey", "error", stateKey(x.cause()));
      case StoreError.EncodingReason.NamespaceCharacters x -> kind("NamespaceCharacters", "actual", (long) x.actual(), "maximum", (long) x.maximum());
      case StoreError.EncodingReason.NamespaceBytes x ->
        kind("NamespaceBytes", "name", preview(x.name()), "minimum", (long) x.minimum(), "maximum", (long) x.maximum());
    };
  }

  private static Map<String, Object> corruption(StoreError.CorruptionReason r) {
    return switch (r) {
      case StoreError.CorruptionReason.Width x -> kind("Width", "record", storedRecord(x.record()), "actual", x.actual(), "expected", x.expected());
      case StoreError.CorruptionReason.VersionRecordCount x -> kind("VersionRecordCount", "actual", (long) x.actual(), "expected", (long) x.expected());
      case StoreError.CorruptionReason.Canonical x -> kind("Value", "context", context(x.context()), "cause", notCanonical(x.cause()));
      case StoreError.CorruptionReason.Decode x -> kind("Value", "context", context(x.context()), "cause", decode(x.cause()));
      case StoreError.CorruptionReason.Hash x -> kind("Hash", "error", hash(x.cause()));
      case StoreError.CorruptionReason.TrieBranchInvariant x -> kind("TrieBranchInvariant");
      case StoreError.CorruptionReason.NodeHashMismatch x -> kind("NodeHashMismatch", "expected", x.expected(), "computed", x.computed());
      case StoreError.CorruptionReason.MissingPerfectNode x -> kind("MissingPerfectNode", "level", (long) x.level(), "index", x.index());
      case StoreError.CorruptionReason.SequenceRecordTooShort x -> kind("SequenceRecordTooShort", "actual", x.actual(), "minimum", x.minimum());
      case StoreError.CorruptionReason.MissingSequenceEntry x -> kind("MissingSequenceEntry", "sequence", x.sequence());
      case StoreError.CorruptionReason.MissingHead x -> kind("MissingHead", "sequence", x.sequence());
      case StoreError.CorruptionReason.StoresOutOfStep x -> kind("StoresOutOfStep", "state", x.state(), "history", x.history(), "values", x.values());
      case StoreError.CorruptionReason.IndexOutOfStep x ->
        kind("IndexOutOfStep", "sequence", x.sequence(), "currentPresent", x.currentPresent(), "nextPresent", x.nextPresent());
    };
  }

  static Map<String, Object> store(StoreError e) {
    return switch (e) {
      case StoreError.Encoding x -> kind("Encoding", "context", context(x.context()), "reason", storeEncoding(x.reason()));
      case StoreError.NotFound x -> kind("NotFound", "keyBytes", x.keyBytes(), "prefix", preview(x.prefix()));
      case StoreError.VersionConflict x -> kind("VersionConflict", "expected", x.expected(), "actual", x.actual());
      case StoreError.UnknownVersion x -> kind("UnknownVersion", "requested", x.requested(), "latest", x.latest());
      case StoreError.Pruned x -> kind("Pruned", "requested", x.requested(), "floor", x.floor());
      case StoreError.Backend x -> kind("Backend", "operation", operation(x.operation()));
      case StoreError.Corrupt x -> kind("Corrupt", "reason", corruption(x.reason()));
      case StoreError.InvalidConfig x -> kind("InvalidConfig", "reason", switch (x.reason()) {
        case StoreError.ConfigReason.ScanChunkSize r -> kind("ScanChunkSize", "actual", (long) r.actual(), "minimum", (long) r.minimum());
        case StoreError.ConfigReason.BlockCacheBytes r -> kind("BlockCacheBytes", "actual", r.actual(), "minimum", r.minimum());
      });
    };
  }
}
