package xyz.kd5ujc.dilf4s.internal

import java.util.function.{Function => JFunction}

import scala.jdk.CollectionConverters._

import xyz.kd5ujc.core.canonical.CanonicalValue
import xyz.kd5ujc.core.hash.Hasher
import xyz.kd5ujc.dilf4s.Hashing.Algorithm
import xyz.kd5ujc.dilf4s.error.{JlvmError => JJlvmError, SchemaReason}
import xyz.kd5ujc.dilf4s.{Result, Value}
import xyz.kd5ujc.jlvm._

import scodec.bits.ByteVector

/**
 * The JLVM for the Java API (docs/specs/jlvm.md): the surface parser and renderer, the canonical form, its encoding
 * and the program id, the JSON surface of values, compilation, and evaluation on the evaluator the caller loaded
 * (`Jlvm.load[F]`, which loads the native secp256k1, BLS12-381 and gnark backends): given it, evaluation is pure.
 */
object Programs {

  private type Wrap = JFunction[Value, CanonicalValue]

  // qualified: the jlvm wildcard import has a Values of its own
  private def jlvm[A](e: Either[JlvmError, A]): Result[A, JJlvmError] =
    xyz.kd5ujc.dilf4s.internal.Values.result(e.left.map(Errors.jlvmError))

  val Version: Int = Program.Version

  def parse(text: String): Result[Program, JJlvmError] = jlvm(Parser.parse(text))
  def render(p:   Program): Result[String, JJlvmError] = jlvm(Parser.render(p))

  def canonical(p:     Program): Result[CanonicalValue, JJlvmError] = jlvm(Parser.canonical(p))
  def fromCanonical(v: CanonicalValue): Result[Program, JJlvmError] = jlvm(Parser.fromCanonical(v))

  def encode(p:     Program): Result[Array[Byte], JJlvmError] = jlvm(Parser.encode(p).map(_.toArray))
  def decode(bytes: Array[Byte]): Result[Program, JJlvmError] = jlvm(Parser.decode(ByteVector(bytes)))

  /** The program's identity: the tagged hash (`dilf4s/jlvm/program/v1`) of its canonical encoding. */
  def id(p: Program, a: Algorithm): Result[Array[Byte], JJlvmError] = idOf(Hashes.hasher(a), p)

  private def idOf[H](h: Hasher[H], p: Program): Result[Array[Byte], JJlvmError] = jlvm(Parser.id[H](p)(using h).map(_.bytes.toArray))

  def compile(p:   Program): Result[Compiled, JJlvmError] = jlvm(Compiled(p))
  def programOf(c: Compiled): Program = c.program

  // ---- a program or data as a host gives it (docs/specs/jlvm.md §7, "Inputs and results")

  def textInput(text: String): Input = Input.Text(text)

  /** Canonical CBOR, copied: `ByteVector(bytes)` copies the caller's array, so what is read is what was given. */
  def cborInput(bytes: Array[Byte]): Input = Input.Cbor(ByteVector(bytes))

  /**
   * Reads and compiles a program as given, metered as an evaluation's read of it is, under the published schedule: a
   * refusal keeps the gas its charges took.
   */
  def read(program: Input, gasLimit: Long): Result[Compiled, xyz.kd5ujc.dilf4s.Jlvm.Refused] =
    xyz.kd5ujc.dilf4s.internal.Values.result(
      Compiled
        .read(program, GasLimit.of(gasLimit), GasSchedule.V3)
        .left
        .map(r => new xyz.kd5ujc.dilf4s.Jlvm.Refused(Errors.jlvmError(r.error), r.gasUsed.value))
    )

  /** The reference's program equality, its literals and defaults compared as `CanonicalValue.same` compares values. */
  def same(a: Program, b: Program): Boolean = Program.same(a, b)

  /** The structural hash, which [[same]] matches. */
  def hash(p: Program): Int = p.hashCode
  def show(p: Program): String = p.toString

  /** Input data or a host binding from its JSON surface: canonical JSON, with `0x`-hex strings as bytes. */
  def parseValue(text: String): Result[CanonicalValue, JJlvmError] = jlvm(JsonSurface.parse(text))

  /** A value's JSON surface text, which [[parseValue]] reads back as the same value. */
  def renderValue(v: CanonicalValue): Result[String, JJlvmError] = jlvm(JsonSurface.render(v))

  // ---- evaluation (the production driver, `Config.Driver.Direct`)

  /** An evaluation's outcome, its value still the reference's: the Java API wraps it. */
  final class Evaluated private[Programs] (
    val gasUsed:  Long,
    val result:   Result[CanonicalValue, JJlvmError],
    val warnings: java.util.List[xyz.kd5ujc.dilf4s.Jlvm.Warning]
  )

  private def warning(w: Warning): xyz.kd5ujc.dilf4s.Jlvm.Warning =
    w match {
      case Warning.AmbiguousPath(path) => new xyz.kd5ujc.dilf4s.Jlvm.Warning.AmbiguousPath(Errors.preview(path))
    }

  private def evaluated(o: Outcome): Evaluated = new Evaluated(o.gasUsed.value, jlvm(o.result), o.warnings.map(warning).asJava)

  /**
   * The bindings, read once through the shared reader ([[xyz.kd5ujc.dilf4s.internal.Values.readEntries]]), from the
   * entry set's own iterator (never its size): each entry, and its name and then its value, taken a single time, no
   * value read for a null name, and nothing past the first entry that is null or holds a null (the reader's refusal:
   * the map's `ArgumentType`). What is read is never read again, so each name and value is the one the caller returned.
   * Never merged: the reference refuses a name given twice.
   */
  private def bindings(
    env:  java.util.Map[String, ? <: Value],
    wrap: Wrap
  ): Result[Vector[(String, CanonicalValue)], SchemaReason.ArgumentType] =
    // qualified: the jlvm wildcard import has a Values of its own
    xyz.kd5ujc.dilf4s.internal.Values
      .readEntries(env, 3, wrap)
      .map(entries => entries.asScala.iterator.map(e => e.getKey -> e.getValue).toVector)

  /**
   * The bindings an evaluation under `c` runs with: none read when its limit is refused, which the reference then
   * refuses before it reads them (`Limit`); else [[bindings]].
   */
  private def admitted(
    env:  java.util.Map[String, ? <: Value],
    wrap: Wrap,
    c:    Config
  ): Result[Vector[(String, CanonicalValue)], SchemaReason.ArgumentType] =
    GasLimit.refusal(c.limit).fold(bindings(env, wrap))(_ => Result.ok(Vector.empty[(String, CanonicalValue)]))

  /** `schedule` 3, the only one published (`GasSchedule.Latest`). The limit as given, so one outside 0 to `MaxGasLimit` is `Limit`. */
  private def config(gasLimit: Long): Config = Config(limit = GasLimit.of(gasLimit), schedule = GasSchedule.V3)

  /**
   * Compiles and evaluates, the limit checked before the bindings are read once ([[admitted]]): the reader's refusal for
   * an entry, name or value the caller's map gives as null (the map's `ArgumentType`). The program and the data are
   * charged as their canonical encodings would be, and a program that does not compile keeps those charges.
   */
  def evaluate(
    j:        Jlvm,
    p:        Program,
    data:     CanonicalValue,
    env:      java.util.Map[String, ? <: Value],
    wrap:     Wrap,
    gasLimit: Long
  ): Result[Evaluated, SchemaReason.ArgumentType] = {
    val c = config(gasLimit)
    admitted(env, wrap, c).map(b => evaluated(j.evaluate(p, data, b, c)))
  }

  /** [[evaluate]] of a program and data as given, each read and charged as given. */
  def evaluateInputs(
    j:        Jlvm,
    program:  Input,
    data:     Input,
    env:      java.util.Map[String, ? <: Value],
    wrap:     Wrap,
    gasLimit: Long
  ): Result[Evaluated, SchemaReason.ArgumentType] = {
    val c = config(gasLimit)
    admitted(env, wrap, c).map(b => evaluated(j.evaluate(program, data, b, c)))
  }

  /** [[evaluate]] of a program already compiled on data as given: its basis charged again, the data as given. */
  def evaluateCompiledInput(
    j:        Jlvm,
    compiled: Compiled,
    data:     Input,
    env:      java.util.Map[String, ? <: Value],
    wrap:     Wrap,
    gasLimit: Long
  ): Result[Evaluated, SchemaReason.ArgumentType] = {
    val c = config(gasLimit)
    admitted(env, wrap, c).map(b => evaluated(j.evaluate(compiled, data, b, c)))
  }

  /** [[evaluate]] on a program already compiled. */
  def evaluateCompiled(
    j:        Jlvm,
    compiled: Compiled,
    data:     CanonicalValue,
    env:      java.util.Map[String, ? <: Value],
    wrap:     Wrap,
    gasLimit: Long
  ): Result[Evaluated, SchemaReason.ArgumentType] = {
    val c = config(gasLimit)
    admitted(env, wrap, c).map(b => evaluated(j.evaluate(compiled, data, b, c)))
  }

  val DefaultGasLimit: Long = GasLimit.Default.amount.value
  val MaxGasLimit: Long = GasLimit.Max.amount.value
  val MaxWarnings: Int = Warning.Max
}
