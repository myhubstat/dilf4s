package xyz.kd5ujc.dilf4s.internal

import java.math.BigInteger

import scala.jdk.CollectionConverters._

import xyz.kd5ujc.accumulators.merkle.{MerkleError, MerkleErrorKind, MerkleHead}
import xyz.kd5ujc.accumulators.poseidon.{PoseidonMerkleError, PoseidonMerkleErrorKind}
import xyz.kd5ujc.accumulators.trie.{KeyMode, TrieError, TrieErrorKind}
import xyz.kd5ujc.core.canonical.{CanonicalError, DecodeFailure, DecodeReason, Preview}
import xyz.kd5ujc.core.hash.{Fr, HashAlgorithm, HashError, PoseidonError}
import xyz.kd5ujc.dilf4s.Hashing.Algorithm
import xyz.kd5ujc.dilf4s.error.{
  CanonicalError => JCanonical,
  DecodeFailure => JDecodeFailure,
  DecodeReason => JDecodeReason,
  HashError => JHash,
  HostType => JHostType,
  MerkleError => JMerkle,
  PathSegment => JPathSegment,
  PoseidonError => JPoseidon,
  PoseidonMerkleError => JPoseidonMerkle,
  Preview => JPreview,
  SchemaReason => JSchemaReason,
  TrieError => JTrie
}
import xyz.kd5ujc.dilf4s.{Merkle, Poseidon, Result, Value}
import xyz.kd5ujc.models.codec_errors.PathSegment

import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/** The Java records mirror the native proof errors' typed reasons case for case; only `message()` renders them. */
object ProofErrorAdapterSuite extends SimpleIOSuite {
  private def short(actual:  Long): HashError = HashError.InvalidLength(HashAlgorithm.Sha256, 32L, actual)
  private def jshort(actual: Long): JHash = new JHash.InvalidLength(Algorithm.SHA_256, 32L, actual)
  private val duplicate = CanonicalError.DuplicateKey(Preview.of("a"))
  private val jduplicate = new JCanonical.DuplicateKey(new JPreview("a", 1L, false))
  private val missing =
    DecodeFailure(List(PathSegment.Key(Preview.of("proof")), PathSegment.Index(2)), DecodeReason.MissingKey(Preview.of("index")))
  private val jmissing =
    new JDecodeFailure(
      java.util.List.of(new JPathSegment.Key(new JPreview("proof", 5L, false)), new JPathSegment.Index(2)),
      new JDecodeReason.MissingKey(new JPreview("index", 5L, false))
    )

  pureTest("every Merkle case maps to its exact Java record, roots as hex") {
    val cases: Vector[(MerkleError, JMerkle)] = Vector(
      MerkleError.IndexOutOfRange(9, 8) -> new JMerkle.IndexOutOfRange(BigInteger.valueOf(9), BigInteger.valueOf(8)),
      MerkleError.InvalidSizes(3, 2)    -> new JMerkle.InvalidSizes(BigInteger.valueOf(3), BigInteger.valueOf(2)),
      MerkleError.InvalidProof(MerkleError.ProofReason.PathTooShort(MerkleError.ProofForm.Inclusion)) ->
      new JMerkle.InvalidProof(new JMerkle.ProofReason.PathTooShort(JMerkle.ProofForm.INCLUSION)),
      MerkleError.RootMismatch(ByteVector(0x01), ByteVector(0xab)) -> new JMerkle.RootMismatch("01", "ab"),
      MerkleError.Encoding(MerkleError.EncodingReason.InvalidDigest(MerkleError.DigestSubject.OldRoot, short(31L))) ->
      new JMerkle.Encoding(new JMerkle.EncodingReason.InvalidDigest(new JMerkle.DigestSubject.OldRoot(), jshort(31L))),
      MerkleError.TooLarge(16777216L) -> new JMerkle.TooLarge(16777216L)
    )
    expect
      .same(MerkleErrorKind.values.toVector, cases.map(_._1.kind))
      .and(expect.same(cases.map(_._2), cases.map(c => Errors.merkleError(c._1))))
      .and(expect.same(JMerkle.Kind.values.toVector.filterNot(_ == JMerkle.Kind.TYPE_MISMATCH), cases.map(_._2.kind)))
  }

  pureTest("every Merkle proof reason, digest subject, head and encoding reason maps to its exact Java mirror") {
    import MerkleError.{DigestSubject, EncodingReason, ProofForm, ProofReason}
    val proof: Vector[(ProofReason, JMerkle.ProofReason)] = Vector(
      ProofReason.PathTooShort(ProofForm.Inclusion)   -> new JMerkle.ProofReason.PathTooShort(JMerkle.ProofForm.INCLUSION),
      ProofReason.PathTooShort(ProofForm.Consistency) -> new JMerkle.ProofReason.PathTooShort(JMerkle.ProofForm.CONSISTENCY),
      ProofReason.PathTooLong(ProofForm.Inclusion)    -> new JMerkle.ProofReason.PathTooLong(JMerkle.ProofForm.INCLUSION),
      ProofReason.PathTooLong(ProofForm.Consistency)  -> new JMerkle.ProofReason.PathTooLong(JMerkle.ProofForm.CONSISTENCY),
      ProofReason.EmptyOldTree                        -> new JMerkle.ProofReason.EmptyOldTree(),
      ProofReason.EqualSizes                          -> new JMerkle.ProofReason.EqualSizes(),
      ProofReason.EmptyPath                           -> new JMerkle.ProofReason.EmptyPath()
    )
    val subjects: Vector[(DigestSubject, JMerkle.DigestSubject)] = Vector(
      DigestSubject.Path(2)       -> new JMerkle.DigestSubject.Path(2),
      DigestSubject.LeafHashes(1) -> new JMerkle.DigestSubject.LeafHashes(1),
      DigestSubject.LeafHash      -> new JMerkle.DigestSubject.LeafHash(),
      DigestSubject.Root          -> new JMerkle.DigestSubject.Root(),
      DigestSubject.OldRoot       -> new JMerkle.DigestSubject.OldRoot(),
      DigestSubject.NewRoot       -> new JMerkle.DigestSubject.NewRoot()
    )
    val heads: Vector[(MerkleHead, JMerkle.Head)] = Vector(
      MerkleHead.Head    -> JMerkle.Head.HEAD,
      MerkleHead.OldHead -> JMerkle.Head.OLD_HEAD,
      MerkleHead.NewHead -> JMerkle.Head.NEW_HEAD
    )
    val encoding: Vector[(EncodingReason, JMerkle.EncodingReason)] = Vector(
      EncodingReason.Canonical(duplicate) -> new JMerkle.EncodingReason.Canonical(jduplicate),
      EncodingReason.Decode(missing)      -> new JMerkle.EncodingReason.Decode(jmissing),
      EncodingReason.InvalidDigest(DigestSubject.Path(0), short(33L)) ->
      new JMerkle.EncodingReason.InvalidDigest(new JMerkle.DigestSubject.Path(0), jshort(33L)),
      EncodingReason.ProofWeight(16777216L)              -> new JMerkle.EncodingReason.ProofWeight(16777216L),
      EncodingReason.HeadSize(MerkleHead.Head, true, 1L) -> new JMerkle.EncodingReason.HeadSize(JMerkle.Head.HEAD, true, 1L)
    )
    val withSubjects = subjects.map(s => EncodingReason.InvalidDigest(s._1, short(31L)))
    val withHeads = heads.map(h => EncodingReason.HeadSize(h._1, false, 64L))
    expect
      .same(Vector(0, 1, 2, 3, 4), proof.map(_._1.ordinal).distinct.sorted)
      .and(expect.same(proof.map(p => new JMerkle.InvalidProof(p._2)), proof.map(p => Errors.merkleError(MerkleError.InvalidProof(p._1)))))
      .and(expect.same(proof.map(_._1.message), proof.map(_._2.message)))
      .and(expect.same(Vector(0, 1, 2, 3, 4, 5), subjects.map(_._1.ordinal)))
      .and(
        expect.same(
          subjects.map(s => new JMerkle.Encoding(new JMerkle.EncodingReason.InvalidDigest(s._2, jshort(31L)))),
          withSubjects.map(r => Errors.merkleError(MerkleError.Encoding(r)))
        )
      )
      .and(expect.same(subjects.map(_._1.label), subjects.map(_._2.label)))
      .and(expect.same(MerkleHead.values.toVector, heads.map(_._1)))
      .and(expect.same(JMerkle.Head.values.toVector, heads.map(_._2)))
      .and(expect.same(heads.map(_._1.wire), heads.map(_._2.wire)))
      .and(
        expect.same(
          heads.map(h => new JMerkle.Encoding(new JMerkle.EncodingReason.HeadSize(h._2, false, 64L))),
          withHeads.map(r => Errors.merkleError(MerkleError.Encoding(r)))
        )
      )
      .and(
        expect.same(
          withHeads.map(_.message),
          withHeads.map(r => Errors.merkleError(MerkleError.Encoding(r))).collect {
            case e: JMerkle.Encoding => e.message
          }
        )
      )
      .and(expect.same(Vector(0, 1, 2, 3, 4), encoding.map(_._1.ordinal)))
      .and(
        expect.same(encoding.map(e => new JMerkle.Encoding(e._2)), encoding.map(e => Errors.merkleError(MerkleError.Encoding(e._1))))
      )
      .and(
        expect.same(
          Vector(missing.message, "the input weighs over 16777216", "head.size of 1 bits is not a tree size"),
          Vector(encoding(1), encoding(3), encoding(4)).map(_._2.message)
        )
      )
      .and(
        expect.same(
          Vector(encoding(1), encoding(3), encoding(4)).map(_._1.message),
          Vector(encoding(1), encoding(3), encoding(4)).map(_._2.message)
        )
      )
  }

  pureTest("every trie case maps to its exact Java record, digests as hex") {
    val fixed2 = KeyMode.fixed(2).toOption.get
    val cases: Vector[(TrieError, JTrie)] = Vector(
      TrieError.InvalidKey(TrieError.KeyReason.FixedLength(2, 3L)) -> new JTrie.InvalidKey(new JTrie.KeyReason.FixedLength(2, 3L)),
      TrieError.MissingNode(ByteVector(0xab, 0xcd))                -> new JTrie.MissingNode("abcd"),
      TrieError.InvalidNode(TrieError.NodeReason.BranchChildren)   -> new JTrie.InvalidNode(JTrie.NodeReason.BRANCH_CHILDREN),
      TrieError.InvalidProof(TrieError.ProofReason.LeafEnd(8L, fixed2)) ->
      new JTrie.InvalidProof(new JTrie.ProofReason.LeafEnd(8L, new JTrie.KeyMode.Fixed(2))),
      TrieError.RootMismatch(ByteVector(0x01), ByteVector(0x02))   -> new JTrie.RootMismatch("01", "02"),
      TrieError.Encoding(TrieError.EncodingReason.Decode(missing)) -> new JTrie.Encoding(new JTrie.EncodingReason.Decode(jmissing)),
      TrieError.NotCovered(TrieError.Query.Prefix)                 -> new JTrie.NotCovered(JTrie.Query.PREFIX),
      TrieError.TooLarge(16777216L)                                -> new JTrie.TooLarge(16777216L)
    )
    expect
      .same(TrieErrorKind.values.toVector, cases.map(_._1.kind))
      .and(expect.same(cases.map(_._2), cases.map(c => Errors.trieError(c._1))))
      .and(expect.same(JTrie.Kind.values.toVector.filterNot(_ == JTrie.Kind.TYPE_MISMATCH), cases.map(_._2.kind)))
  }

  pureTest("every trie key, node and proof reason, key mode and query maps to its exact Java mirror") {
    import TrieError.{KeyReason, NodeReason, ProofReason, Query}
    val fixed2 = KeyMode.fixed(2).toOption.get
    val variable4 = KeyMode.variable(4).toOption.get
    val jfixed2 = new JTrie.KeyMode.Fixed(2)
    val jvariable4 = new JTrie.KeyMode.Variable(4)
    val keys: Vector[(KeyReason, JTrie.KeyReason)] = Vector(
      KeyReason.FixedLength(2, 3L)           -> new JTrie.KeyReason.FixedLength(2, 3L),
      KeyReason.VariableLength(4, 5L)        -> new JTrie.KeyReason.VariableLength(4, 5L),
      KeyReason.FixedWidth(0, 64)            -> new JTrie.KeyReason.FixedWidth(0, 64),
      KeyReason.VariableWidth(-1, 1024)      -> new JTrie.KeyReason.VariableWidth(-1, 1024),
      KeyReason.StoreMode(fixed2, variable4) -> new JTrie.KeyReason.StoreMode(jfixed2, jvariable4),
      KeyReason.StoreMode(variable4, fixed2) -> new JTrie.KeyReason.StoreMode(jvariable4, jfixed2)
    )
    val nodes: Vector[(NodeReason, JTrie.NodeReason)] = Vector(NodeReason.BranchChildren -> JTrie.NodeReason.BRANCH_CHILDREN)
    val proofs: Vector[(ProofReason, JTrie.ProofReason)] = Vector(
      ProofReason.LeafEnd(8L, fixed2)                -> new JTrie.ProofReason.LeafEnd(8L, jfixed2),
      ProofReason.BranchChildren                     -> new JTrie.ProofReason.BranchChildren(),
      ProofReason.BranchValue(Long.MaxValue, fixed2) -> new JTrie.ProofReason.BranchValue(Long.MaxValue, jfixed2),
      ProofReason.BranchDepth(32L, variable4)        -> new JTrie.ProofReason.BranchDepth(32L, jvariable4),
      ProofReason.IncompleteListing                  -> new JTrie.ProofReason.IncompleteListing()
    )
    val queries: Vector[(Query, JTrie.Query)] = Vector(
      Query.Key    -> JTrie.Query.KEY,
      Query.Prefix -> JTrie.Query.PREFIX,
      Query.Range  -> JTrie.Query.RANGE
    )
    expect
      .same(Vector(0, 1, 2, 3, 4), keys.map(_._1.ordinal).distinct.sorted)
      .and(expect.same(keys.map(k => new JTrie.InvalidKey(k._2)), keys.map(k => Errors.trieError(TrieError.InvalidKey(k._1)))))
      .and(expect.same(keys.map(_._1.message), keys.map(_._2.message)))
      .and(expect.same(NodeReason.values.toVector, nodes.map(_._1)))
      .and(expect.same(JTrie.NodeReason.values.toVector, nodes.map(_._2)))
      .and(expect.same(nodes.map(n => new JTrie.InvalidNode(n._2)), nodes.map(n => Errors.trieError(TrieError.InvalidNode(n._1)))))
      .and(expect.same(nodes.map(_._1.message), nodes.map(_._2.message)))
      .and(expect.same(Vector(0, 1, 2, 3, 4), proofs.map(_._1.ordinal)))
      .and(expect.same(proofs.map(p => new JTrie.InvalidProof(p._2)), proofs.map(p => Errors.trieError(TrieError.InvalidProof(p._1)))))
      .and(expect.same(proofs.map(_._1.message), proofs.map(_._2.message)))
      .and(expect.same(Query.values.toVector, queries.map(_._1)))
      .and(expect.same(JTrie.Query.values.toVector, queries.map(_._2)))
      .and(expect.same(queries.map(q => new JTrie.NotCovered(q._2)), queries.map(q => Errors.trieError(TrieError.NotCovered(q._1)))))
      .and(expect.same(queries.map(_._1.label), queries.map(_._2.label)))
  }

  pureTest("every trie encoding reason, digest subject and record field maps to its exact Java mirror") {
    import TrieError.{DigestSubject, EncodingReason, RecordField}
    val fields: Vector[(RecordField, JTrie.RecordField)] = Vector(
      RecordField.StubHash    -> JTrie.RecordField.STUB_HASH,
      RecordField.LeafValue   -> JTrie.RecordField.LEAF_VALUE,
      RecordField.BranchValue -> JTrie.RecordField.BRANCH_VALUE
    )
    val subjects: Vector[(DigestSubject, JTrie.DigestSubject)] =
      Vector(DigestSubject.Root -> new JTrie.DigestSubject.Root(), DigestSubject.ValueHash(3) -> new JTrie.DigestSubject.ValueHash(3)) ++
      fields.map(f => DigestSubject.Record(5, f._1) -> new JTrie.DigestSubject.Record(5, f._2))
    val encoding: Vector[(EncodingReason, JTrie.EncodingReason)] = Vector(
      EncodingReason.Canonical(duplicate) -> new JTrie.EncodingReason.Canonical(jduplicate),
      EncodingReason.Decode(missing)      -> new JTrie.EncodingReason.Decode(jmissing),
      EncodingReason.InvalidDigest(DigestSubject.Root, short(33L)) ->
      new JTrie.EncodingReason.InvalidDigest(new JTrie.DigestSubject.Root(), jshort(33L)),
      EncodingReason.ProofWeight(16777216L) -> new JTrie.EncodingReason.ProofWeight(16777216L),
      EncodingReason.SegmentLength(9L, 1L)  -> new JTrie.EncodingReason.SegmentLength(9L, 1L),
      EncodingReason.SegmentPadding         -> new JTrie.EncodingReason.SegmentPadding(),
      EncodingReason.NullEntryValue         -> new JTrie.EncodingReason.NullEntryValue(),
      EncodingReason.UnfinishedBranches     -> new JTrie.EncodingReason.UnfinishedBranches(),
      EncodingReason.TrailingRecords        -> new JTrie.EncodingReason.TrailingRecords(),
      EncodingReason.BranchChildren         -> new JTrie.EncodingReason.BranchChildren()
    )
    val causeFree = encoding.drop(3) :+ encoding(1)
    expect
      .same(RecordField.values.toVector, fields.map(_._1))
      .and(expect.same(JTrie.RecordField.values.toVector, fields.map(_._2)))
      .and(expect.same(fields.map(_._1.label), fields.map(_._2.label)))
      .and(expect.same(Vector(0, 1, 2), subjects.map(_._1.ordinal).distinct.sorted))
      .and(
        expect.same(
          subjects.map(s => new JTrie.Encoding(new JTrie.EncodingReason.InvalidDigest(s._2, jshort(31L)))),
          subjects.map(s => Errors.trieError(TrieError.Encoding(EncodingReason.InvalidDigest(s._1, short(31L)))))
        )
      )
      .and(expect.same(subjects.map(_._1.label), subjects.map(_._2.label)))
      .and(expect.same((0 until 10).toVector, encoding.map(_._1.ordinal)))
      .and(expect.same(encoding.map(e => new JTrie.Encoding(e._2)), encoding.map(e => Errors.trieError(TrieError.Encoding(e._1)))))
      .and(expect.same(causeFree.map(_._1.message), causeFree.map(_._2.message)))
  }

  pureTest("every Poseidon Merkle case maps to its exact Java record") {
    val cases: Vector[(PoseidonMerkleError, JPoseidonMerkle)] = Vector(
      PoseidonMerkleError.Position(true, 9L, 8L) -> new JPoseidonMerkle.Position(true, 9L, 8L),
      PoseidonMerkleError.Depth(false, 0L)       -> new JPoseidonMerkle.Depth(false, 0L),
      PoseidonMerkleError.OccupiedPosition(3L)   -> new JPoseidonMerkle.OccupiedPosition(3L),
      PoseidonMerkleError.Encoding(
        PoseidonMerkleError.EncodingReason.Element(PoseidonMerkleError.ElementSubject.Root, PoseidonError.NonCanonical(false, 254L))
      ) -> new JPoseidonMerkle.Encoding(
        new JPoseidonMerkle.EncodingReason.Element(new JPoseidonMerkle.ElementSubject.Root(), new JPoseidon.NonCanonical(false, 254L))
      ),
      PoseidonMerkleError.DepthMismatch(16L, 1L) -> new JPoseidonMerkle.DepthMismatch(16L, 1L)
    )
    expect
      .same(PoseidonMerkleErrorKind.values.toVector, cases.map(_._1.kind))
      .and(expect.same(cases.map(_._2), cases.map(c => Errors.poseidonMerkleError(c._1))))
      .and(
        expect.same(JPoseidonMerkle.Kind.values.toVector.filterNot(_ == JPoseidonMerkle.Kind.TYPE_MISMATCH), cases.map(_._2.kind))
      )
  }

  pureTest("every Poseidon Merkle encoding reason and element subject maps to its exact Java mirror") {
    import PoseidonMerkleError.{ElementSubject, EncodingReason}
    val subjects: Vector[(ElementSubject, JPoseidonMerkle.ElementSubject)] = Vector(
      ElementSubject.Sibling(1) -> new JPoseidonMerkle.ElementSubject.Sibling(1),
      ElementSubject.Leaf       -> new JPoseidonMerkle.ElementSubject.Leaf(),
      ElementSubject.Root       -> new JPoseidonMerkle.ElementSubject.Root(),
      ElementSubject.Entry(4)   -> new JPoseidonMerkle.ElementSubject.Entry(4)
    )
    val causes: Vector[(PoseidonError, JPoseidon)] = Vector(
      PoseidonError.NonCanonical(false, 255L) -> new JPoseidon.NonCanonical(false, 255L),
      PoseidonError.NonCanonical(true, 1L)    -> new JPoseidon.NonCanonical(true, 1L),
      PoseidonError.InputCount(17L, 16L)      -> new JPoseidon.InputCount(17L, 16L)
    )
    val elements = for {
      s <- subjects
      c <- causes
    } yield (EncodingReason.Element(s._1, c._1), new JPoseidonMerkle.EncodingReason.Element(s._2, c._2))
    val encoding: Vector[(EncodingReason, JPoseidonMerkle.EncodingReason)] = Vector(
      EncodingReason.Canonical(duplicate)   -> new JPoseidonMerkle.EncodingReason.Canonical(jduplicate),
      EncodingReason.Decode(missing)        -> new JPoseidonMerkle.EncodingReason.Decode(jmissing),
      EncodingReason.ProofWeight(16777216L) -> new JPoseidonMerkle.EncodingReason.ProofWeight(16777216L)
    ) ++ elements
    expect
      .same(Vector(0, 1, 2, 3), subjects.map(_._1.ordinal))
      .and(expect.same(subjects.map(_._1.label), subjects.map(_._2.label)))
      .and(expect.same(Vector(0, 1, 2, 3), encoding.map(_._1.ordinal).distinct.sorted))
      .and(
        expect.same(
          encoding.map(e => new JPoseidonMerkle.Encoding(e._2)),
          encoding.map(e => Errors.poseidonMerkleError(PoseidonMerkleError.Encoding(e._1)))
        )
      )
      .and(expect.same(encoding.drop(1).map(_._1.message), encoding.drop(1).map(_._2.message)))
  }

  /** A list whose elements past the first must never be read: reading one stops the test with that index. */
  final private case class ReadPastRefusal(index: Int) extends RuntimeException(s"element $index was read past a refusal")
  private def onlyFirst[A](first: A): java.util.List[A] = new java.util.AbstractList[A] {
    def size: Int = 1000000
    def get(index: Int): A = if (index == 0) first else throw ReadPastRefusal(index)
  }

  /** A list none of whose elements may be read: reading one stops the test with that index. */
  private def unread[A]: java.util.List[A] = new java.util.AbstractList[A] {
    def size: Int = 1000000
    def get(index: Int): A = throw ReadPastRefusal(index)
  }

  private def err[A, E](result: Result[A, E]): Option[E] = result match {
    case e: Result.Err[A, E] => Some(e.error())
    case _                   => None
  }

  private def merkleDigest(subject: JMerkle.DigestSubject, actual: Long): Option[JMerkle] =
    Some(new JMerkle.Encoding(new JMerkle.EncodingReason.InvalidDigest(subject, jshort(actual))))

  private def trieDigest(subject: JTrie.DigestSubject, actual: Long): Option[JTrie] =
    Some(new JTrie.Encoding(new JTrie.EncodingReason.InvalidDigest(subject, jshort(actual))))

  /** A null element, or one holding a null, of the list at `position`, by its host type and index. */
  private def trieNull(element: JHostType, position: Long, index: Long): Option[JTrie] =
    Some(new JTrie.TypeMismatch(new JSchemaReason.ArgumentType(element, position, java.util.OptionalLong.of(index))))

  private def element(subject: JPoseidonMerkle.ElementSubject, negative: Boolean, bits: Long): Option[JPoseidonMerkle] =
    Some(new JPoseidonMerkle.Encoding(new JPoseidonMerkle.EncodingReason.Element(subject, new JPoseidon.NonCanonical(negative, bits))))

  pureTest("a refusal of the first element of a caller's list reads nothing past it") {
    // a Merkle producer reads every leaf hash's host type before any width (conformance.md section 5): its first
    // element's refusal that stops the read is a null
    val notBytes: JMerkle =
      new JMerkle.TypeMismatch(new JSchemaReason.ArgumentType(JHostType.BYTES, 2L, java.util.OptionalLong.of(0L)))
    expect.same(Some(notBytes), err(Proofs.merkleRoot(true, Algorithm.SHA_256, 2, onlyFirst[Array[Byte]](null))))
  }

  pureTest("the trie builders read each list once, in parameter order: a null element stops the read there") {
    val fixed1 = KeyMode.fixed(1).toOption.get
    val sha = Algorithm.SHA_256
    val noEntry: java.util.Map.Entry[Array[Byte], Array[Byte]] = null
    val noBytes: Array[Byte] = null
    val noRange: java.util.Map.Entry[Array[Byte], java.util.Optional[Array[Byte]]] = null
    // a value hash of another width and a key the mode refuses: refused only once every list has been read
    val refused =
      java.util.List.of[java.util.Map.Entry[Array[Byte], Array[Byte]]](java.util.Map.entry(Array[Byte](0, 1), new Array[Byte](31)))
    val badKey = java.util.List.of[Array[Byte]](Array[Byte](0, 1))
    expect
      .same(trieNull(JHostType.KEY_VALUE_HASH, 2, 0), err(Proofs.trieRoot(sha, fixed1, onlyFirst(noEntry))))
      .and(expect.same(trieDigest(new JTrie.DigestSubject.ValueHash(0), 31L), err(Proofs.trieRoot(sha, fixed1, refused))))
      .and(
        expect
          .same(trieNull(JHostType.KEY_VALUE_HASH, 2, 0), err(Proofs.trieProve(sha, fixed1, onlyFirst(noEntry), unread, unread, unread)))
      )
      .and(expect.same(trieNull(JHostType.BYTES, 3, 0), err(Proofs.trieProve(sha, fixed1, refused, onlyFirst(noBytes), unread, unread))))
      .and(expect.same(trieNull(JHostType.BYTES, 4, 0), err(Proofs.trieProve(sha, fixed1, refused, badKey, onlyFirst(noBytes), unread))))
      .and(
        expect.same(trieNull(JHostType.MAP_ENTRY, 5, 0), err(Proofs.trieProve(sha, fixed1, refused, badKey, badKey, onlyFirst(noRange))))
      )
      .and(
        expect.same(
          trieDigest(new JTrie.DigestSubject.ValueHash(0), 31L),
          err(Proofs.trieProve(sha, fixed1, refused, badKey, badKey, java.util.List.of()))
        )
      )
  }

  pureTest("the trie claim checks refuse a trusted root of the wrong width as the reference does") {
    val fixed1 = KeyMode.fixed(1).toOption.get
    val refused = trieDigest(new JTrie.DigestSubject.Root(), 33L)
    val proof = xyz.kd5ujc.core.canonical.CanonicalValue.EmptyMap
    expect
      .same(
        refused,
        err(Proofs.trieVerify(Algorithm.SHA_256, fixed1, new Array[Byte](33), Array[Byte](0), java.util.Optional.empty(), proof))
      )
      .and(expect.same(refused, err(Proofs.triePrefixQuery(Algorithm.SHA_256, fixed1, new Array[Byte](33), Array.emptyByteArray))))
      .and(
        expect.same(
          trieDigest(new JTrie.DigestSubject.Root(), 31L),
          err(Proofs.trieRangeQuery(Algorithm.SHA_256, fixed1, new Array[Byte](31), Array.emptyByteArray, java.util.Optional.empty()))
        )
      )
  }

  pureTest("merkle_verify through the public API refuses a 31- or 33-byte head root, the call's root, before an oversized claim") {
    // a leaf of 2^24 bytes weighs over MaxProofWeight: the head is checked first, so its width answers
    val claims = Value.bytes(new Array[Byte](1 << 24))
    val proof = Value.nul()
    def verify(root: Array[Byte]) = claims match {
      case ok: Result.Ok[Value.Bytes, ?] => err(Merkle.verifyLeaf(Algorithm.SHA_256, root, 1L, ok.value(), proof))
      case _                             => None
    }
    expect
      .same(merkleDigest(new JMerkle.DigestSubject.Root(), 31L), verify(new Array[Byte](31)))
      .and(expect.same(merkleDigest(new JMerkle.DigestSubject.Root(), 33L), verify(new Array[Byte](33))))
  }

  pureTest("a Java caller's number is named by its sign and its magnitude's bit length") {
    val two = BigInteger.TWO
    val elements: Vector[(BigInteger, Option[JPoseidon])] = Vector(
      BigInteger.valueOf(-1)                  -> Some(new JPoseidon.NonCanonical(true, 1L)),
      BigInteger.ZERO                         -> None,
      BigInteger.ONE                          -> None,
      two.pow(254)                            -> Some(new JPoseidon.NonCanonical(false, 255L)),
      two.pow(254).negate                     -> Some(new JPoseidon.NonCanonical(true, 255L)),
      two.pow(254).negate.add(BigInteger.ONE) -> Some(new JPoseidon.NonCanonical(true, 254L))
    )
    val depths: Vector[(Int, Option[JPoseidonMerkle])] = Vector(
      -1           -> Some(new JPoseidonMerkle.Depth(true, 1L)),
      0            -> Some(new JPoseidonMerkle.Depth(false, 0L)),
      1            -> None,
      257          -> Some(new JPoseidonMerkle.Depth(false, 9L)),
      -256         -> Some(new JPoseidonMerkle.Depth(true, 9L)),
      Int.MinValue -> Some(new JPoseidonMerkle.Depth(true, 32L))
    )
    val positions: Vector[(BigInteger, Option[JPoseidonMerkle])] = Vector(
      BigInteger.valueOf(-1)  -> Some(new JPoseidonMerkle.Position(true, 1L, 8L)),
      BigInteger.ZERO         -> None,
      BigInteger.ONE          -> None,
      two.pow(8)              -> Some(new JPoseidonMerkle.Position(false, 9L, 8L)),
      two.pow(8).negate       -> Some(new JPoseidonMerkle.Position(true, 9L, 8L)),
      BigInteger.valueOf(255) -> None
    )
    expect
      .same(elements, elements.map { case (v, _) => v -> err(Proofs.frCheck(v)) })
      .and(expect.same(depths, depths.map { case (d, _) => d -> err(Proofs.poseidonTreeDepthFits(d)) }))
      .and(expect.same(positions, positions.map { case (p, _) => p -> err(Proofs.poseidonTreePositionFits(8, p)) }))
  }

  pureTest("the Java API's own arguments are named by their typed subjects") {
    val r = Fr.Modulus.bigInteger
    val proof = new Poseidon.MerkleProof(BigInteger.ONE, List(BigInteger.ZERO, r).asJava)
    val entry = new java.util.AbstractMap.SimpleEntry(BigInteger.ZERO, r)
    val inclusion = new Merkle.InclusionProof(0L, 1L, List.empty[Array[Byte]].asJava)
    expect
      .same(element(new JPoseidonMerkle.ElementSubject.Sibling(1), false, 254L), err(Proofs.poseidonProofCheck(proof)))
      .and(
        expect.same(
          element(new JPoseidonMerkle.ElementSubject.Entry(0), false, 254L),
          err(Proofs.poseidonTreeRoot(2, List[java.util.Map.Entry[BigInteger, BigInteger]](entry).asJava))
        )
      )
      .and(
        expect.same(
          element(new JPoseidonMerkle.ElementSubject.Leaf(), true, 2L),
          err(
            Proofs.poseidonVerifyInclusion(
              BigInteger.valueOf(-2),
              new Poseidon.MerkleProof(BigInteger.ZERO, List(BigInteger.ZERO).asJava),
              BigInteger.ZERO,
              1
            )
          )
        )
      )
      .and(
        expect.same(
          // the verifier's depth is checked before the leaf is read, and the path's length before a sibling
          Some(new JPoseidonMerkle.Depth(false, 0L)),
          err(
            Proofs.poseidonVerifyInclusion(
              BigInteger.valueOf(-2),
              new Poseidon.MerkleProof(BigInteger.ZERO, List(BigInteger.ZERO).asJava),
              BigInteger.ZERO,
              0
            )
          )
        )
      )
      .and(
        expect.same(
          Some(new JPoseidonMerkle.DepthMismatch(2L, 1L)),
          err(
            Proofs.poseidonVerifyInclusion(
              BigInteger.ZERO,
              new Poseidon.MerkleProof(BigInteger.valueOf(5), List(BigInteger.valueOf(-1)).asJava),
              BigInteger.ZERO,
              2
            )
          )
        )
      )
      .and(
        expect.same(
          merkleDigest(new JMerkle.DigestSubject.Root(), 31L),
          err(Proofs.verifyInclusion(true, Algorithm.SHA_256, new Array[Byte](31), new Array[Byte](32), inclusion))
        )
      )
      .and(
        expect.same(
          merkleDigest(new JMerkle.DigestSubject.LeafHashes(1), 31L),
          err(Proofs.merkleRoot(true, Algorithm.SHA_256, 2, List(new Array[Byte](32), new Array[Byte](31)).asJava))
        )
      )
  }
}
