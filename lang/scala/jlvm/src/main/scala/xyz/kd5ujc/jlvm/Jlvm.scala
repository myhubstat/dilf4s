package xyz.kd5ujc.jlvm

import cats.data.{EitherT, State}
import cats.effect.Sync
import cats.syntax.all._

import scala.collection.immutable.TreeMap

import xyz.kd5ujc.core.canonical.{Allowance, CanonicalValue, Cbor, InputCharge, Metered}

/**
 * A program checked for evaluation ([[Node.compile]]): its special forms are well-formed. It keeps what its read was
 * charged ([[ChargeBasis]]), which every evaluation of it charges again. Not a case class, so no product mirror can pair
 * a program with a tree [[Node.compile]] did not produce.
 */
final class Compiled private (val program: Program, val root: Node, val basis: ChargeBasis) {
  override def equals(that: Any): Boolean = that match {
    case c: Compiled => c.program == program && c.root == root && c.basis == basis
    case _           => false
  }
  override def hashCode: Int = (program, root, basis).hashCode
  override def toString: String = s"Compiled($program, $root, $basis)"
}

object Compiled {

  /**
   * Compiles a program the host holds as a value. Its basis is its canonical form's: that encoding's length, and its
   * non-integer rationals' units, as a read of the encoding would charge them (jlvm.md §7).
   */
  def apply(program: Program): Either[JlvmError, Compiled] = apply(program, Kernels.Default)

  /** Compiles with `kernels` ordering the `let` names: production passes [[Kernels.Default]]. */
  private[jlvm] def apply(program: Program, kernels: Kernels): Either[JlvmError, Compiled] =
    for {
      root <- Node.compile(program, kernels)
      form <- Parser.canonical(program)
    } yield new Compiled(program, root, ChargeBasis(Cbor.encodedLength(form), rationalUnits(form), 0L))

  /**
   * Reads and compiles a program as given, metered as an evaluation's reading of it is (jlvm.md §7): a limit outside
   * its range is `Limit`, with no gas used; then the program's bytes are charged from its length, before any is read
   * (`OutOfGas` past the limit); then each literal's exponent (text) or non-integer rational (an encoding) as the
   * reader reaches it; then the program's checks and its compilation. A refusal keeps the gas the charges before it
   * took. The result keeps the units charged, which each evaluation of it charges again.
   */
  def read(program: Input, limit: GasLimit, schedule: GasSchedule = GasSchedule.Latest): Either[Refused, Compiled] =
    read(program, limit, schedule, Kernels.Default)

  private[jlvm] def read(program: Input, limit: GasLimit, schedule: GasSchedule, kernels: Kernels): Either[Refused, Compiled] = {
    val meter = new Reading.Meter(schedule.io.getOrElse(IoCharges.Free), limit.amount)
    for {
      _                <- GasLimit.refusal(limit).map(Refused(_, Gas.Zero)).toLeft(())
      (t, measured, n) <- Reading.programBytes(meter, Reading.Taken.Nothing, Reading.GivenProgram.Source(program))
      (read, u)        <- Reading.program(meter, t, measured, kernels)
      compiled <- read match {
        case Reading.ProgramRead.Read(p)  => Node.compile(p, kernels).bimap(Refused(_, u.used), new Compiled(p, _, u.basis(n)))
        case Reading.ProgramRead.Ready(c) => Right(c)
      }
    } yield compiled
  }

  private val counting: Allowance[Long, Nothing] = (units, c) =>
    c match {
      case InputCharge.Rational(n, d) => Right(units + IoCharges.rationalUnits(n, d))
      case InputCharge.Exponent(_)    => Right(units)
    }

  private def rationalUnits(form: CanonicalValue): Long = Metered.rationals(form, counting, 0L).merge
}

/** How to evaluate: the gas limit and schedule, and which driver runs the semantics. */
final case class Config(
  limit:    GasLimit = GasLimit.Default,
  schedule: GasSchedule = GasSchedule.Latest,
  driver:   Config.Driver = Config.Driver.Direct
)

object Config {

  enum Driver {

    /**
     * The production driver: the explicit continuation stack as one pure tail-recursive function of (step, stack,
     * meter). Constant host stack, and no monad per step.
     */
    case Direct

    /** The same stack machine run by `tailRecM` over cats-mtl `Stateful`/`Raise`: a reference, ~12x slower per step. */
    case StackMachine

    /** Nested computations mirroring the program: the reference the stack machines are checked against. */
    case Recursive
  }
}

/**
 * The JLVM. Evaluation is a pure function of the program, the data, the host bindings, the gas limit, the language
 * version and the gas schedule; it reports the gas used whether it succeeds or fails. Obtain one with [[Jlvm.load]],
 * which loads the cryptographic backends once.
 */
final class Jlvm private (crypto: CryptoOps) {

  private type Run[A] = EitherT[State[Meter, *], JlvmError, A]

  /**
   * Evaluates `compiled` against `data`. `env` holds the host bindings by name, as the host gives them (a `Map`, or
   * entries that may name a binding twice), read as `$name` (e.g. `$ordinal`); `let` and callback bindings shadow them.
   * Out of gas, the whole limit is used. The order of an evaluation is jlvm.md §7's: a limit over [[GasLimit.Max]]
   * (`Limit`), then a name `env` gives twice, then a name that is not text ([[admitted]]), each with no gas used; then
   * the inputs' charges and reads ([[Reading]]), then the run. `env` is traversed once, and none of it past a name's
   * second appearance. A value given is charged as its canonical encoding would be: that length, and its non-integer
   * rationals; a compiled program, its [[ChargeBasis]].
   *
   * Every byte string in `data`, `env` and a program's literals is flat ([[FlatBytes]]: core's `CBytes` compacts what it
   * is given, once, when the host builds the value), so none is a rope. A host's lazy view (`ByteVector.viewAt`, `map`,
   * `reverse`) is one chunk too, whose reads run host code: a host should not pass one.
   */
  def evaluate(
    compiled: Compiled,
    data:     CanonicalValue,
    env:      Iterable[(String, CanonicalValue)] = Map.empty,
    config:   Config = Config()
  ): Outcome = evaluate(compiled, data, env, config, Kernels.Default)

  /** [[evaluate]] with `kernels` ordering bindings and values: production passes [[Kernels.Default]]. */
  private[jlvm] def evaluate(
    compiled: Compiled,
    data:     CanonicalValue,
    env:      Iterable[(String, CanonicalValue)],
    config:   Config,
    kernels:  Kernels
  ): Outcome = evaluated(Reading.GivenProgram.Ready(compiled), Reading.GivenData.Value(data), env, config, kernels)

  /** Evaluates `compiled` against data as given ([[Input]]), charged as given (jlvm.md §7). */
  def evaluate(compiled: Compiled, data: Input, env: Iterable[(String, CanonicalValue)], config: Config): Outcome =
    evaluated(Reading.GivenProgram.Ready(compiled), Reading.GivenData.Source(data), env, config, Kernels.Default)

  /**
   * Reads, compiles and evaluates a program as given against data as given, each charged as given (jlvm.md §7): a
   * refusal of either, or of the program's compilation, keeps the gas taken before it.
   */
  def evaluate(program: Input, data: Input, env: Iterable[(String, CanonicalValue)], config: Config): Outcome =
    evaluate(program, data, env, config, Kernels.Default)

  private[jlvm] def evaluate(
    program: Input,
    data:    Input,
    env:     Iterable[(String, CanonicalValue)],
    config:  Config,
    kernels: Kernels
  ): Outcome =
    evaluated(Reading.GivenProgram.Source(program), Reading.GivenData.Source(data), env, config, kernels)

  /**
   * Compiles and evaluates a program the host holds as a value, charged as its canonical encoding would be; a program
   * that does not compile uses the input charges taken before its compilation.
   */
  def evaluate(program: Program, data: CanonicalValue, env: Iterable[(String, CanonicalValue)], config: Config): Outcome =
    evaluated(Reading.GivenProgram.Value(program), Reading.GivenData.Value(data), env, config, Kernels.Default)

  /**
   * One evaluation, in jlvm.md §7's order: the limit and the bindings' names, with no gas used; the program's bytes and
   * then the data's, from their lengths; the program read, then the data, each charge as its reader reaches it; the
   * program compiled; the run; the result's charge. Each refusal keeps the gas taken before it.
   */
  private def evaluated(
    program: Reading.GivenProgram,
    data:    Reading.GivenData,
    env:     Iterable[(String, CanonicalValue)],
    config:  Config,
    kernels: Kernels
  ): Outcome = {
    val meter = new Reading.Meter(config.schedule.io.getOrElse(IoCharges.Free), config.limit.amount)
    val outcome = for {
      entries                <- admitted(env, config).leftMap(Refused(_, Gas.Zero))
      (charged, measured, _) <- Reading.programBytes(meter, Reading.Taken.Nothing, program)
      withData               <- Reading.dataBytes(meter, charged, data)
      (read, afterProgram)   <- Reading.program(meter, withData, measured, kernels)
      (value, afterData)     <- Reading.data(meter, afterProgram, data)
      root <- read match {
        case Reading.ProgramRead.Read(p)  => Node.compile(p, kernels).leftMap(Refused(_, afterData.used))
        case Reading.ProgramRead.Ready(c) => Right(c.root)
      }
    } yield run(root, value, entries, config, kernels, afterData.used)
    outcome.fold(r => Outcome(r.gasUsed, Left(r.error)), identity)
  }

  /**
   * The host bindings an evaluation runs with, `env` traversed once, so the names checked are the ones bound (a view or
   * a collection that can be traversed only once gives no other); or what it refuses before it reads anything, with no
   * gas used (jlvm.md sections 4.1 and 7): a limit over [[GasLimit.Max]] (`Limit`), before `env` is read; then the
   * names ([[HostNames.admitted]]): a name `env` gives twice (`Malformed` `DuplicateBinding`), none past its second
   * appearance read, then a name that is not text, the first in code-point order (`Malformed` `BindingName`). Host
   * bindings are never merged, so none is dropped or replaced, and never charged.
   */
  private def admitted(
    env:    Iterable[(String, CanonicalValue)],
    config: Config
  ): Either[JlvmError, Vector[(String, CanonicalValue)]] =
    GasLimit.refusal(config.limit).toLeft(env).flatMap(HostNames.admitted)

  private def run(
    root:    Node,
    data:    CanonicalValue,
    env:     Vector[(String, CanonicalValue)],
    config:  Config,
    kernels: Kernels,
    inputs:  Gas
  ): Outcome = {
    val semantics = new Semantics(config.schedule, crypto, kernels)
    val first = semantics.start(root, Scope(data, TreeMap.from(env)(using kernels.names)))
    val start = Meter(inputs, config.limit.amount)
    val (meter, result) = config.driver match {
      case Config.Driver.StackMachine => Machine.stackMachine[Run](semantics, first).value.run(start).value
      case Config.Driver.Recursive    => Machine.recursive[Run](semantics, first).value.run(start).value
      case Config.Driver.Direct       => Machine.direct(semantics, first, start)
    }
    val (charged, returned) = resultCharged(config.schedule, meter, result)
    Outcome(charged.used, returned, charged.warnings)
  }

  /** A schedule with [[IoCharges]] charges a value returned per node and per byte of its encoding, last (jlvm.md §7). */
  private def resultCharged(
    schedule: GasSchedule,
    meter:    Meter,
    result:   Either[JlvmError, CanonicalValue]
  ): (Meter, Either[JlvmError, CanonicalValue]) =
    (schedule.io, result) match {
      case (Some(io), Right(value)) =>
        io.resulted(value, meter.limit - meter.used)
          .fold(
            over => (meter.copy(used = meter.limit), Left(JlvmError.OutOfGas((meter.used + over).value, meter.limit.value))),
            charge => (meter.copy(used = meter.used + charge), result)
          )
      case _ => (meter, result)
    }
}

object Jlvm {

  /** Loads the cryptographic backends (native libraries) and returns an evaluator. */
  def load[F[_]: Sync]: F[Jlvm] = CryptoOps.load[F].map(new Jlvm(_))

  /** [[load]] with the pure BN254 engine ([[CryptoOps.reference]]): the evaluator the vectors record. */
  private[jlvm] def reference[F[_]: Sync]: F[Jlvm] = CryptoOps.reference[F].map(new Jlvm(_))
}
