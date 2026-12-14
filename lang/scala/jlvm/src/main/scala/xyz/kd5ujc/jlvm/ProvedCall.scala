package xyz.kd5ujc.jlvm

import cats.syntax.all._

import xyz.kd5ujc.accumulators.ValueCommitment
import xyz.kd5ujc.core.canonical.{CanonicalError, CanonicalValue, Cbor, DecodeFailure, MagnitudeBits, Preview}
import xyz.kd5ujc.core.hash.{DomainTag, Sha256, TaggedHash}
import xyz.kd5ujc.models.jlvm_errors.JlvmErrorKind
import xyz.kd5ujc.models.{zk_jlvm => zk}

import scodec.bits.ByteVector

/**
 * A proved call (docs/specs/zk-jlvm.md section 1): the program, the input data, the host bindings by name and the gas
 * limit, run under language [[Program.Version]] and the latest gas schedule. The gas limit is the one the SP1 guest
 * reads, any 64-bit unsigned integer; one outside that range has no statement ([[ProvedCall.NoStatement.GasLimit]]).
 */
final case class ProvedCall(program: Program, data: CanonicalValue, env: Map[String, CanonicalValue], gasLimit: BigInt)

/**
 * A proved call's statement (zk-jlvm.md sections 2 and 3): what the guest `dilf4s-zk-jlvm-call` commits for a call,
 * computed natively by [[statement]], and the check a verifier makes after `groth16_verify`, [[checkStatement]], of a
 * proof's public values against the call it has in mind. Each digest is a SHA-256 tagged hash of a value commitment
 * (merkle.md section 2) within the encoding ceiling; a call one of whose digests passes it has no statement.
 */
object ProvedCall {

  val InputTag: String = "dilf4s/zk/jlvm/input/v1"
  val BindingTag: String = "dilf4s/zk/jlvm/binding/v1"
  val BindingsTag: String = "dilf4s/zk/jlvm/bindings/v1"
  val ResultTag: String = "dilf4s/zk/jlvm/result/v1"

  /** The domain tags a statement's digests use, the program's identity's included. */
  val Tags: List[String] = List(Parser.ProgramTag, InputTag, BindingTag, BindingsTag, ResultTag)

  /** The largest gas limit the guest reads: 2^64 - 1. */
  val MaxGasLimit: BigInt = (BigInt(1) << 64) - 1

  /** Why a call has no statement: a gas limit the guest cannot read, or a digest past the encoding ceiling. */
  enum NoStatement {

    /** The gas limit is not a 64-bit unsigned integer: its sign and its magnitude's bit length (conformance.md §8). */
    case GasLimit(negative: Boolean, bits: Int)

    /**
     * The bindings name a binding twice: a map whose ordering tells apart two keys that are the same text (a
     * `TreeMap`'s, say) holds both. A call names each binding once, and the guest refuses one that does not.
     */
    case DuplicateBinding(name: Preview)

    /** The program's identity: its canonical encoding passes the ceiling (`Limit` `ProgramEncoding`). */
    case Program(cause: JlvmError)

    /** The input data's commitment passes the ceiling. */
    case Input(cause: Cbor.TooLarge)

    /** A binding's name is not text (it holds a lone surrogate), or its encoding passes the ceiling. */
    case BindingName(name: Preview, cause: CanonicalError | Cbor.TooLarge)

    /** A binding's value's commitment passes the ceiling. */
    case BindingValue(name: Preview, cause: Cbor.TooLarge)

    /** The result's commitment passes the ceiling (no JLVM value reaches it: its weight is capped at 2^24). */
    case Result(cause: Cbor.TooLarge)
  }

  /** Why public values are not a statement (zk-jlvm.md section 2). */
  enum Undecodable {

    /** They are not canonical CBOR. */
    case Cbor(cause: CanonicalError)

    /** They are not a `zk-jlvm-statement`. */
    case Statement(cause: DecodeFailure)

    /** The decoded statement cannot be encoded again. */
    case Encode(cause: CanonicalError | xyz.kd5ujc.core.canonical.Cbor.TooLarge)

    /** They are not the decoded statement's canonical encoding. */
    case NotCanonical

    /**
     * Their outcome is no error's record: `op` is present exactly for the kinds `Type`, `Arity`, `Arithmetic`, `Domain`
     * and `Crypto`, and `cause` for `Crypto` alone (zk-jlvm.md section 2).
     */
    case ErrorRecord(record: zk.ZkJlvmError)
  }

  /** A field of a statement, by the key the schema gives it; `version` is not one, as another version does not decode. */
  enum Field(val wire: String) {
    case Language extends Field("language")
    case Schedule extends Field("schedule")
    case Program extends Field("program")
    case Input extends Field("input")
    case Bindings extends Field("bindings")
    case GasLimit extends Field("gasLimit")
    case GasUsed extends Field("gasUsed")
    case Outcome extends Field("outcome")
  }

  /** A field whose committed value is not the call's: `expected`, the call's, and `committed`, the public values'. */
  enum Mismatch {
    case Language(expected: BigInt, committed: BigInt)
    case Schedule(expected: BigInt, committed: BigInt)
    case Program(expected: ByteVector, committed: ByteVector)
    case Input(expected: ByteVector, committed: ByteVector)
    case Bindings(expected: ByteVector, committed: ByteVector)
    case GasLimit(expected: BigInt, committed: BigInt)
    case GasUsed(expected: BigInt, committed: BigInt)
    case Outcome(expected: zk.ZkJlvmOutcome, committed: zk.ZkJlvmOutcome)

    def field: Field = this match {
      case Language(_, _) => Field.Language
      case Schedule(_, _) => Field.Schedule
      case Program(_, _)  => Field.Program
      case Input(_, _)    => Field.Input
      case Bindings(_, _) => Field.Bindings
      case GasLimit(_, _) => Field.GasLimit
      case GasUsed(_, _)  => Field.GasUsed
      case Outcome(_, _)  => Field.Outcome
    }
  }

  /** Why public values are not the statement of a call ([[checkStatement]]). */
  enum Refusal {

    /** The public values are not a statement. */
    case PublicValues(cause: Undecodable)

    /** The call has no statement. */
    case NoStatement(cause: ProvedCall.NoStatement)

    /** A field of the statement is not the call's. */
    case Mismatch(mismatch: ProvedCall.Mismatch)
  }

  private def tag(t: String): TaggedHash[Sha256] = TaggedHash[Sha256](DomainTag.literal(t))
  private val inputHash = tag(InputTag)
  private val bindingHash = tag(BindingTag)
  private val bindingsHash = tag(BindingsTag)
  private val resultHash = tag(ResultTag)

  /** The program's identity, `Parser.id` under SHA-256. */
  def programDigest(p: Program): Either[NoStatement, ByteVector] =
    Parser.id[Sha256](p).bimap(NoStatement.Program(_), _.bytes)

  /** The input data's digest, `taggedHash_SHA-256(InputTag, commit(data))`, the commitment streamed into the hash. */
  def inputDigest(data: CanonicalValue): Either[NoStatement, ByteVector] =
    ValueCommitment.source(data).bimap(NoStatement.Input(_), inputHash.of(_).bytes)

  /** A result's digest, `taggedHash_SHA-256(ResultTag, commit(value))`. */
  def resultDigest(value: CanonicalValue): Either[NoStatement, ByteVector] =
    ValueCommitment.source(value).bimap(NoStatement.Result(_), resultHash.of(_).bytes)

  /**
   * The host bindings' digest: `BindingsTag` over each binding's `BindingTag` digest of `cbor(name) || commit(value)`,
   * in name order (UTF-8 byte order, which is code-point order: [[HostNames.Order]]). A map of values would drop a binding to
   * null, which differs from an unbound name. Every name is read as text within the ceiling, then every commitment
   * checked against it, in that order, before anything is hashed; names and values are streamed into their hashes,
   * never built whole.
   */
  private def bindingsDigest(env: Map[String, CanonicalValue]): Either[NoStatement, ByteVector] = {
    val ordered = env.toVector.sortBy(_._1)(using HostNames.Order)
    for {
      names <- ordered.traverse {
        case (n, _) =>
          CanonicalValue
            .text(n)
            .leftWiden[CanonicalError | Cbor.TooLarge]
            .flatMap(Cbor.source(_))
            .leftMap(NoStatement.BindingName(Preview.of(n), _))
      }
      values <- ordered.traverse { case (n, v) => ValueCommitment.source(v).leftMap(NoStatement.BindingValue(Preview.of(n), _)) }
    } yield bindingsHash(names.zip(values).foldLeft(ByteVector.empty) { case (acc, (n, v)) => acc ++ bindingHash.of(n ++ v).bytes }).bytes
  }

  /**
   * A statement's record of an error (zk-jlvm.md section 2): its kind, its `op`, and a `Crypto` error's cause by its
   * family and kind. Never its reason, which the vectors pin but no statement commits.
   */
  def errorRecord(e: JlvmError): zk.ZkJlvmError =
    zk.ZkJlvmError(
      e.kind,
      e.site,
      e.cause.map {
        case CryptoCause.Signing(x)        => zk.ZkJlvmSigningCause(x.kind)
        case CryptoCause.Sigma(x)          => zk.ZkJlvmSigmaCause(x.kind)
        case CryptoCause.Zk(x)             => zk.ZkJlvmZkCause(x.kind)
        case CryptoCause.Groth16(x)        => zk.ZkJlvmGroth16Cause(x.kind)
        case CryptoCause.Vrf(x)            => zk.ZkJlvmVrfCause(x.kind)
        case CryptoCause.Hash(x)           => zk.ZkJlvmHashCause(x.kind)
        case CryptoCause.Merkle(x)         => zk.ZkJlvmMerkleCause(x.kind)
        case CryptoCause.Trie(x)           => zk.ZkJlvmTrieCause(x.kind)
        case CryptoCause.Poseidon(x)       => zk.ZkJlvmPoseidonCause(x.kind)
        case CryptoCause.PoseidonMerkle(x) => zk.ZkJlvmPoseidonMerkleCause(x.kind)
      }
    )

  private val language: BigInt = BigInt(Program.Version)
  private val schedule: BigInt = BigInt(GasSchedule.Latest.version)

  /**
   * The limit evaluation runs under, once a call's is a 64-bit unsigned integer, or [[NoStatement.GasLimit]]. Every
   * limit over `GasLimit.Max` (2^53 - 1) is `Limit` with no gas used, and a statement commits that error's kind alone,
   * so one past `Long`'s range runs as `Long.MaxValue`, which is such a limit.
   */
  def readGasLimit(gasLimit: BigInt): Either[NoStatement, xyz.kd5ujc.jlvm.GasLimit] =
    Either.cond(
      gasLimit >= 0 && gasLimit <= MaxGasLimit,
      xyz.kd5ujc.jlvm.GasLimit.of(if (gasLimit.isValidLong) gasLimit.toLong else Long.MaxValue),
      NoStatement.GasLimit(gasLimit < 0, MagnitudeBits.of(gasLimit))
    )

  /**
   * The bindings' names, each once: the first found again in their iteration order, the same text as an earlier one,
   * is [[NoStatement.DuplicateBinding]]. Only the names are read, never a value, none past that one, and they are
   * compared, never hashed.
   */
  def distinctNames(names: Iterable[String]): Either[NoStatement, Unit] =
    HostNames.repeated(names).map(name => NoStatement.DuplicateBinding(Preview.of(name))).toLeft(())

  /** Runs `call`: the gas it used, and its outcome as the statement commits it. */
  private def run(jlvm: Jlvm, call: ProvedCall, limit: xyz.kd5ujc.jlvm.GasLimit): Either[NoStatement, (BigInt, zk.ZkJlvmOutcome)] = {
    val o = jlvm.evaluate(call.program, call.data, call.env, Config(limit = limit))
    o.result
      .fold(e => Right(errorRecord(e)), v => resultDigest(v).map(zk.ZkJlvmResult(_)))
      .map(outcome => (BigInt(o.gasUsed.value), outcome))
  }

  /**
   * The statement of `call`: its gas limit read as the guest reads it, its binding names each once, then its digests,
   * then its evaluation. A call
   * with no statement is refused before it runs when its gas limit, program, data or bindings have none, and after it
   * when its result has none.
   */
  def statement(jlvm: Jlvm, call: ProvedCall): Either[NoStatement, zk.ZkJlvmStatement] =
    for {
      l        <- readGasLimit(call.gasLimit)
      _        <- distinctNames(call.env.keys)
      program  <- programDigest(call.program)
      input    <- inputDigest(call.data)
      bindings <- bindingsDigest(call.env)
      ran      <- run(jlvm, call, l)
    } yield zk.ZkJlvmStatement(1, language, schedule, program, input, bindings, call.gasLimit, ran._1, ran._2)

  /** The statement's canonical CBOR: what the guest commits as its public values. */
  def publicValues(s: zk.ZkJlvmStatement): Either[CanonicalError | Cbor.TooLarge, ByteVector] =
    zk.ZkJlvmStatement.codec.encode(s).leftWiden[CanonicalError | Cbor.TooLarge].flatMap(Cbor.encode(_))

  /** Whether `e` is a record an error has: `op` exactly for the kinds with a site, and `cause` for `Crypto` alone. */
  private def isErrorRecord(e: zk.ZkJlvmError): Boolean = {
    val sited = e.error match {
      case JlvmErrorKind.Type | JlvmErrorKind.Arity | JlvmErrorKind.Arithmetic | JlvmErrorKind.Domain | JlvmErrorKind.Crypto => true
      case JlvmErrorKind.Malformed | JlvmErrorKind.Limit | JlvmErrorKind.OutOfGas                                            => false
    }
    e.op.isDefined == sited && (e.cause.isEmpty || e.error == JlvmErrorKind.Crypto)
  }

  /**
   * Public values decoded as a statement: canonical CBOR of exactly one `zk-jlvm-statement`, nothing before or after,
   * that re-encodes to themselves, and whose outcome, if an error's, is a record an error has.
   */
  def decodeStatement(bytes: ByteVector): Either[Undecodable, zk.ZkJlvmStatement] =
    for {
      value <- Cbor.decode(bytes).leftMap(Undecodable.Cbor(_))
      s     <- zk.ZkJlvmStatement.codec.decoder.decode(value).leftMap(Undecodable.Statement(_))
      again <- publicValues(s).leftMap(Undecodable.Encode(_))
      _     <- Either.cond(again == bytes, (), Undecodable.NotCanonical)
      _ <- s.outcome match {
        case e: zk.ZkJlvmError if !isErrorRecord(e) => Left(Undecodable.ErrorRecord(e))
        case _: zk.ZkJlvmError | _: zk.ZkJlvmResult => Right(())
      }
    } yield s

  private def same[A](expected: A, committed: A)(mismatch: (A, A) => Mismatch): Either[Refusal, Unit] =
    Either.cond(expected == committed, (), Refusal.Mismatch(mismatch(expected, committed)))

  /**
   * Checks that `publicValues` are the statement of `call` (zk-jlvm.md section 3), after `groth16_verify` has accepted a
   * proof of them under the guest's key: the statement they decode to, or the first refusal, in this order. The call's
   * gas limit is read first, then its binding names checked each once, then the public values decoded. The fields the call alone gives are compared next, before
   * it runs, the cheapest first: `language`, `schedule`, `gasLimit`, then the digests `program`, `input` and `bindings`.
   * The call then runs, and `gasUsed` and `outcome` are compared. A field that differs is a [[Refusal.Mismatch]] with the
   * call's value and the committed one; a call with no statement is a [[Refusal.NoStatement]], where its digest is
   * computed.
   */
  def checkStatement(jlvm: Jlvm, call: ProvedCall, publicValues: ByteVector): Either[Refusal, zk.ZkJlvmStatement] = {
    def needs[A](e: Either[NoStatement, A]): Either[Refusal, A] = e.leftMap(Refusal.NoStatement(_))
    for {
      l         <- needs(readGasLimit(call.gasLimit))
      _         <- needs(distinctNames(call.env.keys))
      committed <- decodeStatement(publicValues).leftMap(Refusal.PublicValues(_))
      _         <- same(language, committed.language)(Mismatch.Language(_, _))
      _         <- same(schedule, committed.schedule)(Mismatch.Schedule(_, _))
      _         <- same(call.gasLimit, committed.gasLimit)(Mismatch.GasLimit(_, _))
      program   <- needs(programDigest(call.program))
      _         <- same(program, committed.program)(Mismatch.Program(_, _))
      input     <- needs(inputDigest(call.data))
      _         <- same(input, committed.input)(Mismatch.Input(_, _))
      bindings  <- needs(bindingsDigest(call.env))
      _         <- same(bindings, committed.bindings)(Mismatch.Bindings(_, _))
      ran       <- needs(run(jlvm, call, l))
      _         <- same(ran._1, committed.gasUsed)(Mismatch.GasUsed(_, _))
      _         <- same(ran._2, committed.outcome)(Mismatch.Outcome(_, _))
    } yield committed
  }
}
