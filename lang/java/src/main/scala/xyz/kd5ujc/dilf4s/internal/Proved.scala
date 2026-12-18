package xyz.kd5ujc.dilf4s.internal

import java.math.BigInteger
import java.util.function.{Function => JFunction}

import cats.syntax.all._

import scala.collection.immutable.TreeMap
import scala.jdk.CollectionConverters._
import scala.jdk.OptionConverters._

import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor}
import xyz.kd5ujc.dilf4s.{Hashing, ProvedCall => J, Result, Value, error => E}
import xyz.kd5ujc.jlvm.{Jlvm, Program, ProvedCall => S}
import xyz.kd5ujc.models.{zk_jlvm => zk}

import scodec.bits.ByteVector

/**
 * A proved call for the Java API (docs/specs/zk-jlvm.md): the reference's statement and its check (`ProvedCall`), their
 * values and refusals as the Java API's. A digest is made by the API's own `digest`, which owns the bytes it is given.
 */
object Proved {

  val InputTag: String = S.InputTag
  val BindingTag: String = S.BindingTag
  val BindingsTag: String = S.BindingsTag
  val ResultTag: String = S.ResultTag
  val MaxGasLimit: BigInteger = S.MaxGasLimit.bigInteger

  private type Digest = JFunction[Array[Byte], Hashing.Digest]
  private type Wrap = JFunction[Value, CanonicalValue]

  /** Why the gas limit is not a 64-bit unsigned integer, if it is not one: checked before the bindings are read. */
  def gasLimit(gasLimit: BigInteger): java.util.Optional[J.NoStatement] =
    S.readGasLimit(BigInt(gasLimit)).left.toOption.map(noStatement).toJava

  /** Why the bridge's one read of the bindings refused them. */
  private enum Unread {

    /** An entry the caller's map gives as null, or holding a null name or value. */
    case HostNull

    /** A name given twice: the reference's refusal. */
    case Refused(cause: S.NoStatement)
  }

  private val NullBinding: E.SchemaReason.ArgumentType =
    new E.SchemaReason.ArgumentType(E.HostType.MAP, 3L, java.util.OptionalLong.empty())

  /**
   * The bindings, read once, from the entry set's own iterator (never its size): each entry, and its name and then its
   * value, taken a single time, no value read for a null name, and nothing past the first entry that is null or holds
   * a null. What is read is never read again, so each name and
   * value is the one the caller returned. Then the names, up to the first given twice (a map holding two keys of the
   * same text, an `IdentityHashMap`'s), compared and never hashed; only then is a value converted (`wrap`), into a map
   * that compares its names.
   */
  private def bindings(env: java.util.Map[String, ? <: Value], wrap: Wrap): Either[Unread, TreeMap[String, CanonicalValue]] =
    LazyList
      .from(env.entrySet.iterator.asScala)
      .foldLeftM(Vector.empty[(String, Value)])((read, e) =>
        Option(e)
          .flatMap(x => Option(x.getKey).flatMap(name => Option[Value](x.getValue).map(name -> _)))
          .toRight(Unread.HostNull)
          .map(read :+ _)
      )
      .flatTap(read => S.distinctNames(read.view.map(_._1)).leftMap(Unread.Refused(_)))
      .map(read => TreeMap.from(read.iterator.map((name, v) => name -> wrap(v))))

  /**
   * The statement of a call whose arguments are present and whose gas limit is read ([[gasLimit]]): the bindings read
   * once ([[bindings]]), then the reference's statement.
   */
  def statement(
    j:        Jlvm,
    p:        Program,
    data:     CanonicalValue,
    env:      java.util.Map[String, ? <: Value],
    wrap:     Wrap,
    gasLimit: BigInteger,
    digest:   Digest
  ): Result[J.Statement, J.NoStatement] =
    Values.result(
      bindings(env, wrap).leftMap {
        case Unread.HostNull       => new J.NoStatement.TypeMismatch(NullBinding)
        case Unread.Refused(cause) => noStatement(cause)
      }
        .flatMap(b => S.statement(j, S(p, data, b, BigInt(gasLimit))).leftMap(noStatement))
        .map(statementOf(digest))
    )

  def decodeStatement(publicValues: Array[Byte], digest: Digest): Result[J.Statement, J.Undecodable] =
    Values.result(S.decodeStatement(ByteVector(publicValues)).bimap(undecodable, statementOf(digest)))

  /**
   * The check of a call whose arguments are present and whose gas limit is read ([[gasLimit]]): the bindings read once
   * ([[bindings]]), then the reference's check.
   */
  def checkStatement(
    j:            Jlvm,
    p:            Program,
    data:         CanonicalValue,
    env:          java.util.Map[String, ? <: Value],
    wrap:         Wrap,
    gasLimit:     BigInteger,
    publicValues: Array[Byte],
    digest:       Digest
  ): Result[J.Statement, J.Refusal] =
    Values.result(
      bindings(env, wrap).leftMap {
        case Unread.HostNull       => new J.Refusal.TypeMismatch(NullBinding)
        case Unread.Refused(cause) => new J.Refusal.NoStatement(noStatement(cause))
      }
        .flatMap(b => S.checkStatement(j, S(p, data, b, BigInt(gasLimit)), ByteVector(publicValues)).leftMap(refusal(digest)))
        .map(statementOf(digest))
    )

  private def tooLarge(e: Cbor.TooLarge): E.EncodeError.TooLarge = new E.EncodeError.TooLarge(e.limit)

  private def unencodable(e: CanonicalError | Cbor.TooLarge): J.Unencodable =
    e match {
      case t: Cbor.TooLarge  => new J.Unencodable.TooLarge(tooLarge(t))
      case c: CanonicalError => new J.Unencodable.NotCanonical(Errors.canonicalError(c))
    }

  private def noStatement(e: S.NoStatement): J.NoStatement =
    e match {
      case S.NoStatement.GasLimit(negative, bits)  => new J.NoStatement.GasLimit(negative, bits)
      case S.NoStatement.DuplicateBinding(name)    => new J.NoStatement.DuplicateBinding(Errors.preview(name))
      case S.NoStatement.Program(cause)            => new J.NoStatement.Program(Errors.jlvmError(cause))
      case S.NoStatement.Input(cause)              => new J.NoStatement.Input(tooLarge(cause))
      case S.NoStatement.BindingName(name, cause)  => new J.NoStatement.BindingName(Errors.preview(name), unencodable(cause))
      case S.NoStatement.BindingValue(name, cause) => new J.NoStatement.BindingValue(Errors.preview(name), tooLarge(cause))
      case S.NoStatement.Result(cause)             => new J.NoStatement.Result(tooLarge(cause))
    }

  private def undecodable(e: S.Undecodable): J.Undecodable =
    e match {
      case S.Undecodable.Cbor(cause)      => new J.Undecodable.Cbor(Errors.canonicalError(cause))
      case S.Undecodable.Statement(cause) => new J.Undecodable.Statement(Errors.canonicalDecodeFailure(cause))
      case S.Undecodable.Encode(cause)    => new J.Undecodable.Encode(unencodable(cause))
      case S.Undecodable.NotCanonical     => new J.Undecodable.NotCanonical()
      case S.Undecodable.ErrorRecord(e)   => new J.Undecodable.ErrorRecord(failedOf(e))
    }

  private def refusal(digest: Digest)(e: S.Refusal): J.Refusal =
    e match {
      case S.Refusal.PublicValues(cause) => new J.Refusal.PublicValues(undecodable(cause))
      case S.Refusal.NoStatement(cause)  => new J.Refusal.NoStatement(noStatement(cause))
      case S.Refusal.Mismatch(mismatch)  => new J.Refusal.Mismatch(mismatchOf(digest)(mismatch))
    }

  private def mismatchOf(digest: Digest)(m: S.Mismatch): J.Mismatch = {
    def d(b: ByteVector): Hashing.Digest = digest(b.toArray)
    m match {
      case S.Mismatch.Language(e, c) => new J.Mismatch.Language(e.bigInteger, c.bigInteger)
      case S.Mismatch.Schedule(e, c) => new J.Mismatch.Schedule(e.bigInteger, c.bigInteger)
      case S.Mismatch.Program(e, c)  => new J.Mismatch.Program(d(e), d(c))
      case S.Mismatch.Input(e, c)    => new J.Mismatch.Input(d(e), d(c))
      case S.Mismatch.Bindings(e, c) => new J.Mismatch.Bindings(d(e), d(c))
      case S.Mismatch.GasLimit(e, c) => new J.Mismatch.GasLimit(e.bigInteger, c.bigInteger)
      case S.Mismatch.GasUsed(e, c)  => new J.Mismatch.GasUsed(e.bigInteger, c.bigInteger)
      case S.Mismatch.Outcome(e, c)  => new J.Mismatch.Outcome(outcomeOf(digest)(e), outcomeOf(digest)(c))
    }
  }

  private def statementOf(digest: Digest)(s: zk.ZkJlvmStatement): J.Statement =
    new J.Statement(
      s.language.bigInteger,
      s.schedule.bigInteger,
      digest(s.program.toArray),
      digest(s.input.toArray),
      digest(s.bindings.toArray),
      s.gasLimit.bigInteger,
      s.gasUsed.bigInteger,
      outcomeOf(digest)(s.outcome)
    )

  private def outcomeOf(digest: Digest)(o: zk.ZkJlvmOutcome): J.Outcome =
    o match {
      case zk.ZkJlvmResult(result) => new J.Outcome.Returned(digest(result.toArray))
      case e: zk.ZkJlvmError       => failedOf(e)
    }

  private def failedOf(e: zk.ZkJlvmError): J.Outcome.Failed =
    new J.Outcome.Failed(jlvmKind(e.error), e.op.map(Errors.jlvmSite).toJava, e.cause.map(causeOf).toJava)

  private def causeOf(c: zk.ZkJlvmCause): J.Cause =
    c match {
      case zk.ZkJlvmSigningCause(k)        => new J.Cause.Signing(signingKind(k))
      case zk.ZkJlvmSigmaCause(k)          => new J.Cause.Sigma(sigmaKind(k))
      case zk.ZkJlvmZkCause(k)             => new J.Cause.Zk(zkKind(k))
      case zk.ZkJlvmGroth16Cause(k)        => new J.Cause.Groth16(groth16Kind(k))
      case zk.ZkJlvmVrfCause(k)            => new J.Cause.Vrf(vrfKind(k))
      case zk.ZkJlvmHashCause(k)           => new J.Cause.Hash(hashKind(k))
      case zk.ZkJlvmMerkleCause(k)         => new J.Cause.Merkle(merkleKind(k))
      case zk.ZkJlvmTrieCause(k)           => new J.Cause.Trie(trieKind(k))
      case zk.ZkJlvmPoseidonCause(k)       => new J.Cause.Poseidon(poseidonKind(k))
      case zk.ZkJlvmPoseidonMerkleCause(k) => new J.Cause.PoseidonMerkle(poseidonMerkleKind(k))
    }

  private def jlvmKind(k: xyz.kd5ujc.models.jlvm_errors.JlvmErrorKind): E.JlvmError.Kind = {
    import xyz.kd5ujc.models.jlvm_errors.{JlvmErrorKind => M}
    k match {
      case M.Malformed  => E.JlvmError.Kind.MALFORMED
      case M.Type       => E.JlvmError.Kind.TYPE
      case M.Arity      => E.JlvmError.Kind.ARITY
      case M.Arithmetic => E.JlvmError.Kind.ARITHMETIC
      case M.Domain     => E.JlvmError.Kind.DOMAIN
      case M.Crypto     => E.JlvmError.Kind.CRYPTO
      case M.Limit      => E.JlvmError.Kind.LIMIT
      case M.OutOfGas   => E.JlvmError.Kind.OUT_OF_GAS
    }
  }

  private def signingKind(k: xyz.kd5ujc.models.crypto_errors.CryptoErrorKind): E.CryptoError.Kind = {
    import xyz.kd5ujc.models.crypto_errors.{CryptoErrorKind => M}
    k match {
      case M.InvalidEncoding => E.CryptoError.Kind.INVALID_ENCODING
      case M.InvalidKey      => E.CryptoError.Kind.INVALID_KEY
      case M.BackendFailure  => E.CryptoError.Kind.BACKEND_FAILURE
    }
  }
  private def sigmaKind(k: xyz.kd5ujc.models.crypto_errors.SigmaErrorKind): E.SigmaError.Kind = {
    import xyz.kd5ujc.models.crypto_errors.{SigmaErrorKind => M}
    k match {
      case M.InvalidProposition => E.SigmaError.Kind.INVALID_PROPOSITION
      case M.InvalidPoint       => E.SigmaError.Kind.INVALID_POINT
      case M.ProofLength        => E.SigmaError.Kind.PROOF_LENGTH
      case M.ResponseOutOfRange => E.SigmaError.Kind.RESPONSE_OUT_OF_RANGE
    }
  }
  private def zkKind(k: xyz.kd5ujc.models.crypto_errors.ZkErrorKind): E.ZkError.Kind = {
    import xyz.kd5ujc.models.crypto_errors.{ZkErrorKind => M}
    k match {
      case M.Malformed    => E.ZkError.Kind.MALFORMED
      case M.InvalidPoint => E.ZkError.Kind.INVALID_POINT
    }
  }
  private def groth16Kind(k: xyz.kd5ujc.models.crypto_errors.Groth16ErrorKind): E.Groth16Error.Kind = {
    import xyz.kd5ujc.models.crypto_errors.{Groth16ErrorKind => M}
    k match {
      case M.Malformed          => E.Groth16Error.Kind.MALFORMED
      case M.InvalidProof       => E.Groth16Error.Kind.INVALID_PROOF
      case M.PairingCheckFailed => E.Groth16Error.Kind.PAIRING_CHECK_FAILED
      case M.Rejected           => E.Groth16Error.Kind.REJECTED
    }
  }
  private def vrfKind(k: xyz.kd5ujc.models.crypto_errors.VrfErrorKind): E.VrfError.Kind = {
    import xyz.kd5ujc.models.crypto_errors.{VrfErrorKind => M}
    k match {
      case M.Malformed           => E.VrfError.Kind.MALFORMED
      case M.InvalidPublicKey    => E.VrfError.Kind.INVALID_PUBLIC_KEY
      case M.SmallOrderPublicKey => E.VrfError.Kind.SMALL_ORDER_PUBLIC_KEY
      case M.InvalidGamma        => E.VrfError.Kind.INVALID_GAMMA
      case M.NonCanonicalScalar  => E.VrfError.Kind.NON_CANONICAL_SCALAR
      case M.ChallengeMismatch   => E.VrfError.Kind.CHALLENGE_MISMATCH
      case M.KeyMismatch         => E.VrfError.Kind.KEY_MISMATCH
      case M.HashToCurveFailed   => E.VrfError.Kind.HASH_TO_CURVE_FAILED
      case M.ZeroNonce           => E.VrfError.Kind.ZERO_NONCE
    }
  }
  private def hashKind(k: xyz.kd5ujc.models.hash_errors.HashErrorKind): E.HashError.Kind = {
    import xyz.kd5ujc.models.hash_errors.{HashErrorKind => M}
    k match {
      case M.InvalidLength    => E.HashError.Kind.INVALID_LENGTH
      case M.InvalidHex       => E.HashError.Kind.INVALID_HEX
      case M.InvalidDomainTag => E.HashError.Kind.INVALID_DOMAIN_TAG
      case M.InvalidExpansion => E.HashError.Kind.INVALID_EXPANSION
      case M.UnknownAlgorithm => E.HashError.Kind.UNKNOWN_ALGORITHM
    }
  }
  private def merkleKind(k: xyz.kd5ujc.models.proofs_errors.MerkleErrorKind): E.MerkleError.Kind = {
    import xyz.kd5ujc.models.proofs_errors.{MerkleErrorKind => M}
    k match {
      case M.IndexOutOfRange => E.MerkleError.Kind.INDEX_OUT_OF_RANGE
      case M.InvalidSizes    => E.MerkleError.Kind.INVALID_SIZES
      case M.InvalidProof    => E.MerkleError.Kind.INVALID_PROOF
      case M.RootMismatch    => E.MerkleError.Kind.ROOT_MISMATCH
      case M.Encoding        => E.MerkleError.Kind.ENCODING
      case M.TooLarge        => E.MerkleError.Kind.TOO_LARGE
    }
  }
  private def trieKind(k: xyz.kd5ujc.models.proofs_errors.TrieErrorKind): E.TrieError.Kind = {
    import xyz.kd5ujc.models.proofs_errors.{TrieErrorKind => M}
    k match {
      case M.InvalidKey   => E.TrieError.Kind.INVALID_KEY
      case M.MissingNode  => E.TrieError.Kind.MISSING_NODE
      case M.InvalidNode  => E.TrieError.Kind.INVALID_NODE
      case M.InvalidProof => E.TrieError.Kind.INVALID_PROOF
      case M.RootMismatch => E.TrieError.Kind.ROOT_MISMATCH
      case M.Encoding     => E.TrieError.Kind.ENCODING
      case M.NotCovered   => E.TrieError.Kind.NOT_COVERED
      case M.TooLarge     => E.TrieError.Kind.TOO_LARGE
    }
  }
  private def poseidonKind(k: xyz.kd5ujc.models.proofs_errors.PoseidonErrorKind): E.PoseidonError.Kind = {
    import xyz.kd5ujc.models.proofs_errors.{PoseidonErrorKind => M}
    k match {
      case M.InputCount   => E.PoseidonError.Kind.INPUT_COUNT
      case M.NonCanonical => E.PoseidonError.Kind.NON_CANONICAL
    }
  }
  private def poseidonMerkleKind(k: xyz.kd5ujc.models.proofs_errors.PoseidonMerkleErrorKind): E.PoseidonMerkleError.Kind = {
    import xyz.kd5ujc.models.proofs_errors.{PoseidonMerkleErrorKind => M}
    k match {
      case M.Position         => E.PoseidonMerkleError.Kind.POSITION
      case M.Depth            => E.PoseidonMerkleError.Kind.DEPTH
      case M.OccupiedPosition => E.PoseidonMerkleError.Kind.OCCUPIED_POSITION
      case M.Encoding         => E.PoseidonMerkleError.Kind.ENCODING
      case M.DepthMismatch    => E.PoseidonMerkleError.Kind.DEPTH_MISMATCH
    }
  }
}
