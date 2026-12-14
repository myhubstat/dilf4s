package xyz.kd5ujc.accumulators

import scala.compiletime.testing.{ErrorKind, typeCheckErrors}
import scala.compiletime.{constValueTuple, erasedValue, summonFrom}
import scala.deriving.Mirror

import xyz.kd5ujc.accumulators.merkle.{MerkleError, MerkleErrorKind}
import xyz.kd5ujc.accumulators.poseidon.{PoseidonMerkleError, PoseidonMerkleErrorKind}
import xyz.kd5ujc.accumulators.trie.{KeyMode, TrieError, TrieErrorKind}
import xyz.kd5ujc.core.canonical.{CanonicalError, DecodeFailure, DecodeReason, Preview}
import xyz.kd5ujc.core.hash.{HashError, PoseidonError}

import scodec.bits.ByteVector
import weaver.FunSuite

/** The Merkle, trie and Poseidon Merkle families are native: typed payloads, retained causes, and the wire's kinds. */
object TypedProofErrorSuite extends FunSuite {
  private inline def typedField[T]: Boolean = inline erasedValue[T] match {
    case _: String                                              => false
    case _: Int | _: Long | _: Boolean | _: BigInt | _: Preview => true
    case _: ByteVector                                          => true
    // Causes owned elsewhere are leaves: their own families carry their own guards.
    case _: CanonicalError | _: DecodeFailure | _: HashError | _: PoseidonError => true
    // A key mode is a validated value (an abstract case class without a mirror), named whole in a refusal.
    case _: KeyMode => true
    // Each owned sum is checked separately below to stay within compiler inline depth.
    case _: MerkleError.ProofReason | _: MerkleError.ProofForm | _: MerkleError.DigestSubject | _: MerkleError.EncodingReason => true
    case _: TrieError.KeyReason | _: TrieError.NodeReason | _: TrieError.ProofReason | _: TrieError.DigestSubject             => true
    case _: TrieError.EncodingReason | _: TrieError.Query | _: TrieError.RecordField                                          => true
    case _: PoseidonMerkleError.ElementSubject | _: PoseidonMerkleError.EncodingReason                                        => true
    case _: Option[t] => typedField[t]
    case _: Vector[t] => typedField[t]
    case _: List[t]   => typedField[t]
    case _: Map[k, v] => typedField[k] && typedField[v]
    case _ =>
      summonFrom {
        case m: Mirror.ProductOf[T] => typedFields[m.MirroredElemTypes]
        case m: Mirror.SumOf[T]     => typedCases[m.MirroredElemTypes]
        case _                      => false
      }
  }

  private inline def typedFields[T <: Tuple]: Boolean = inline erasedValue[T] match {
    case _: EmptyTuple => true
    case _: (h *: t)   => typedField[h] && typedFields[t]
  }

  private inline def typedProduct[T]: Boolean = summonFrom {
    case m: Mirror.ProductOf[T] => typedFields[m.MirroredElemTypes]
  }

  private inline def typedCases[T <: Tuple]: Boolean = inline erasedValue[T] match {
    case _: EmptyTuple              => true
    case _: (a *: b *: c *: d *: t) => typedProduct[a] && typedProduct[b] && typedProduct[c] && typedProduct[d] && typedCases[t]
    case _: (h *: t)                => typedProduct[h] && typedCases[t]
  }

  private inline def typedPayloads[T](using m: Mirror.SumOf[T]): Boolean = typedCases[m.MirroredElemTypes]

  test("payload checks reject strings, including strings inside containers") {
    expect
      .same(false, typedFields[String *: EmptyTuple])
      .and(expect.same(false, typedFields[Option[String] *: EmptyTuple]))
      .and(expect.same(false, typedFields[List[String] *: EmptyTuple]))
      .and(expect.same(false, typedFields[Vector[String] *: EmptyTuple]))
      .and(expect.same(false, typedFields[Map[Int, String] *: EmptyTuple]))
      .and(expect.same(false, typedFields[(Int, String) *: EmptyTuple]))
      .and(expect.same(false, typedFields[Any *: EmptyTuple]))
      .and(expect.same(true, typedFields[Long *: ByteVector *: BigInt *: EmptyTuple]))
  }

  test("Merkle, trie and Poseidon Merkle errors have no string payloads, including nested reasons") {
    expect(typedPayloads[MerkleError], "MerkleError payloads must be typed")
      .and(expect(typedPayloads[MerkleError.ProofReason], "Merkle proof reasons are typed"))
      .and(expect(typedPayloads[MerkleError.ProofForm], "Merkle proof forms are closed cases"))
      .and(expect(typedPayloads[MerkleError.DigestSubject], "Merkle digest subjects are typed"))
      .and(expect(typedPayloads[MerkleError.EncodingReason], "Merkle encoding reasons retain causes"))
      .and(expect(typedPayloads[TrieError], "TrieError payloads must be typed"))
      .and(expect(typedPayloads[TrieError.KeyReason], "trie key reasons are typed"))
      .and(expect(typedPayloads[TrieError.NodeReason], "trie node reasons are closed cases"))
      .and(expect(typedPayloads[TrieError.ProofReason], "trie proof reasons are typed"))
      .and(expect(typedPayloads[TrieError.DigestSubject], "trie digest subjects are typed"))
      .and(expect(typedPayloads[TrieError.EncodingReason], "trie encoding reasons retain causes"))
      .and(expect(typedPayloads[TrieError.Query], "trie queries are closed cases"))
      .and(expect(typedPayloads[TrieError.RecordField], "trie record fields are closed cases"))
      .and(expect(typedPayloads[PoseidonMerkleError], "PoseidonMerkleError payloads must be typed"))
      .and(expect(typedPayloads[PoseidonMerkleError.ElementSubject], "Poseidon element subjects are typed"))
      .and(expect(typedPayloads[PoseidonMerkleError.EncodingReason], "Poseidon encoding reasons retain causes"))
  }

  /** A sum's case names, in declaration order. */
  private inline def labels[T](using m: Mirror.SumOf[T]): Vector[String] =
    constValueTuple[m.MirroredElemLabels].productIterator.map(_.toString).toVector

  test("each family declares exactly the wire's kinds, in order") {
    expect
      .same(MerkleErrorKind.values.toVector.map(_.wire), labels[MerkleError])
      .and(expect.same(TrieErrorKind.values.toVector.map(_.wire), labels[TrieError]))
      .and(expect.same(PoseidonMerkleErrorKind.values.toVector.map(_.wire), labels[PoseidonMerkleError]))
  }

  test("each case maps to its own kind") {
    val cause = DecodeFailure(Nil, DecodeReason.MissingKey(Preview.of("index")))
    val merkle = Vector(
      MerkleError.IndexOutOfRange(1, 1),
      MerkleError.InvalidSizes(2, 1),
      MerkleError.InvalidProof(MerkleError.ProofReason.EmptyPath),
      MerkleError.RootMismatch(ByteVector(1), ByteVector(2)),
      MerkleError.Encoding(MerkleError.EncodingReason.Decode(cause)),
      MerkleError.TooLarge(1)
    )
    val trie = Vector(
      TrieError.InvalidKey(TrieError.KeyReason.FixedWidth(0, 1024)),
      TrieError.MissingNode(ByteVector(1)),
      TrieError.InvalidNode(TrieError.NodeReason.BranchChildren),
      TrieError.InvalidProof(TrieError.ProofReason.BranchChildren),
      TrieError.RootMismatch(ByteVector(1), ByteVector(2)),
      TrieError.Encoding(TrieError.EncodingReason.Decode(cause)),
      TrieError.NotCovered(TrieError.Query.Key),
      TrieError.TooLarge(1)
    )
    val poseidon = Vector(
      PoseidonMerkleError.Position(false, 1, 0),
      PoseidonMerkleError.Depth(false, 0),
      PoseidonMerkleError.OccupiedPosition(1),
      PoseidonMerkleError.Encoding(PoseidonMerkleError.EncodingReason.Decode(cause)),
      PoseidonMerkleError.DepthMismatch(2, 1)
    )
    // one sample per case, in declaration order, each carrying the kind of the same position
    expect
      .same(labels[MerkleError], merkle.map(_.productPrefix))
      .and(expect.same(MerkleErrorKind.values.toVector, merkle.map(_.kind)))
      .and(expect.same(labels[TrieError], trie.map(_.productPrefix)))
      .and(expect.same(TrieErrorKind.values.toVector, trie.map(_.kind)))
      .and(expect.same(labels[PoseidonMerkleError], poseidon.map(_.productPrefix)))
      .and(expect.same(PoseidonMerkleErrorKind.values.toVector, poseidon.map(_.kind)))
  }

  test("typed constructor positive controls compile") {
    val accepted = List(
      typeCheckErrors(
        "import xyz.kd5ujc.accumulators.merkle.MerkleError.*; InvalidProof(ProofReason.PathTooLong(ProofForm.Inclusion))"
      ),
      typeCheckErrors(
        "import xyz.kd5ujc.accumulators.merkle.MerkleError.*; RootMismatch(scodec.bits.ByteVector(1), scodec.bits.ByteVector(2))"
      ),
      typeCheckErrors(
        "import xyz.kd5ujc.accumulators.merkle.MerkleError.*; Encoding(EncodingReason.HeadSize(xyz.kd5ujc.accumulators.merkle.MerkleHead.Head, true, 1L))"
      ),
      typeCheckErrors("import xyz.kd5ujc.accumulators.trie.TrieError.*; InvalidKey(KeyReason.FixedWidth(0, 1024))"),
      typeCheckErrors("import xyz.kd5ujc.accumulators.trie.TrieError.*; MissingNode(scodec.bits.ByteVector(1))"),
      typeCheckErrors("import xyz.kd5ujc.accumulators.trie.TrieError.*; InvalidNode(NodeReason.BranchChildren)"),
      typeCheckErrors("import xyz.kd5ujc.accumulators.trie.TrieError.*; InvalidProof(ProofReason.IncompleteListing)"),
      typeCheckErrors(
        "import xyz.kd5ujc.accumulators.trie.TrieError.*; RootMismatch(scodec.bits.ByteVector(1), scodec.bits.ByteVector(2))"
      ),
      typeCheckErrors("import xyz.kd5ujc.accumulators.trie.TrieError.*; Encoding(EncodingReason.TrailingRecords)"),
      typeCheckErrors("import xyz.kd5ujc.accumulators.trie.TrieError.*; NotCovered(Query.Prefix)"),
      typeCheckErrors("import xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.*; Encoding(EncodingReason.ProofWeight(1L))")
    )
    expect.same(11, accepted.size).and(expect.same(List.empty, accepted.flatten))
  }

  test("the compiler rejects every former string constructor") {
    val rejected = List(
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.merkle.MerkleError.InvalidProof("bad")"""),
      2 -> typeCheckErrors("""xyz.kd5ujc.accumulators.merkle.MerkleError.RootMismatch("aa", "bb")"""),
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.merkle.MerkleError.Encoding("bad")"""),
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.trie.TrieError.InvalidKey("bad")"""),
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.trie.TrieError.MissingNode("ab")"""),
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.trie.TrieError.InvalidNode("bad")"""),
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.trie.TrieError.InvalidProof("bad")"""),
      2 -> typeCheckErrors("""xyz.kd5ujc.accumulators.trie.TrieError.RootMismatch("aa", "bb")"""),
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.trie.TrieError.Encoding("bad")"""),
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.trie.TrieError.NotCovered("the key")"""),
      1 -> typeCheckErrors("""xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError.Encoding("bad")""")
    )
    rejected.foldLeft(expect.same(11, rejected.size)) {
      case (acc, (count, errors)) => acc.and(expect.same(List.fill(count)(ErrorKind.Typer), errors.map(_.kind)))
    }
  }

  test("the generated kinds and the families' whole wire views exist, now that decode-refusal holds no free text") {
    val accepted = List(
      typeCheckErrors("type Kept = xyz.kd5ujc.models.proofs_errors.MerkleErrorKind"),
      typeCheckErrors("type Kept = xyz.kd5ujc.models.proofs_errors.TrieErrorKind"),
      typeCheckErrors("type Kept = xyz.kd5ujc.models.proofs_errors.PoseidonMerkleErrorKind"),
      typeCheckErrors("type Kept = xyz.kd5ujc.models.proofs_errors.VersionedTrieErrorKind"),
      typeCheckErrors("type View = xyz.kd5ujc.models.proofs_errors.MerkleError"),
      typeCheckErrors("type View = xyz.kd5ujc.models.proofs_errors.TrieError"),
      typeCheckErrors("type View = xyz.kd5ujc.models.proofs_errors.PoseidonMerkleError"),
      typeCheckErrors("type View = xyz.kd5ujc.models.proofs_errors.VersionedTrieError")
    )
    expect.same(8, accepted.size).and(expect.same(List.empty, accepted.flatten))
  }

  test("the generated families hold typed reasons, so no text reaches them in place of a native error") {
    val rejected = List(
      typeCheckErrors("""xyz.kd5ujc.models.proofs_errors.MerkleError.InvalidProof("bad")"""),
      typeCheckErrors("""xyz.kd5ujc.models.proofs_errors.TrieError.InvalidKey("bad")"""),
      typeCheckErrors("""xyz.kd5ujc.models.proofs_errors.PoseidonMerkleError.Encoding("bad")"""),
      typeCheckErrors("""xyz.kd5ujc.models.proofs_errors.VersionedTrieError.Malformed("bad")""")
    )
    rejected.foldLeft(expect.same(4, rejected.size))((acc, errors) => acc.and(expect.same(List(ErrorKind.Typer), errors.map(_.kind))))
  }

  test("every proof and store family projects onto its whole view, with no import, as the generated views say") {
    // the generated views say so; each family's projection is in its companion's implicit scope
    val present = List(
      typeCheckErrors(
        "summon[xyz.kd5ujc.core.canonical.WireProjection[xyz.kd5ujc.accumulators.merkle.MerkleError, xyz.kd5ujc.models.proofs_errors.MerkleError]]"
      ),
      typeCheckErrors(
        "summon[xyz.kd5ujc.core.canonical.WireProjection[xyz.kd5ujc.accumulators.trie.TrieError, xyz.kd5ujc.models.proofs_errors.TrieError]]"
      ),
      typeCheckErrors(
        "summon[xyz.kd5ujc.core.canonical.WireProjection[xyz.kd5ujc.accumulators.poseidon.PoseidonMerkleError, xyz.kd5ujc.models.proofs_errors.PoseidonMerkleError]]"
      ),
      typeCheckErrors(
        "summon[xyz.kd5ujc.core.canonical.WireProjection[xyz.kd5ujc.accumulators.versioned.VersionedTrieError, xyz.kd5ujc.models.proofs_errors.VersionedTrieError]]"
      ),
      typeCheckErrors(
        "summon[xyz.kd5ujc.core.canonical.WireProjection[xyz.kd5ujc.storage.StoreError, xyz.kd5ujc.models.store_errors.StoreError]]"
      )
    )
    expect.same(5, present.size).and(expect.same(List.fill(5)(List.empty), present))
  }
}
