package xyz.kd5ujc.benchmarks

import java.lang.management.{GarbageCollectorMXBean, ManagementFactory}
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}
import java.util.Locale
import java.util.concurrent.Executors

import cats.data.NonEmptyList
import cats.effect.std.SecureRandom
import cats.effect.unsafe.IORuntimeConfig
import cats.effect.{ExitCode, IO, IOApp, Ref, Resource}
import cats.syntax.all._

import scala.annotation.tailrec
import scala.concurrent.ExecutionContext
import scala.concurrent.duration.Duration
import scala.jdk.CollectionConverters._

import xyz.kd5ujc.core.canonical.{CanonicalValue, Cbor, Preview}
import xyz.kd5ujc.crypto.bls.Bls12381
import xyz.kd5ujc.crypto.signing.Secp256k1
import xyz.kd5ujc.jlvm._
import xyz.kd5ujc.models.jlvm_errors.JlvmErrorKind

import com.sun.management.HotSpotDiagnosticMXBean
import scodec.bits.ByteVector

import GasCases.{GasCase, Work}

/**
 * Prices the JLVM's operations against the anchor, `secp256k1_verify`, by **ratio**, with common-mode rejection
 * (docs/specs/jlvm.md §7, "Calibration"). Every case is timed in short rounds in one thread. A round is
 *
 * `probe, s1, s2, reference, s2, s1, probe`, with `(s1, s2)` either (anchor, case) or (case, anchor), chosen at random,
 *
 * so it is a palindrome: drift that is linear across the round cancels in every ratio (case/anchor, case/reference,
 * reference/anchor). Each occurrence of anchor, case and reference times its program once and its baseline (the same
 * argument reads) twice, in batches of about [[Target]] ns, and prints the three gross batches ([[Protocol]]), each
 * with the collections that ran inside it. The probe is a fixed compute-bound kernel: it shows the core's speed during
 * the round, so rounds on a throttled or migrated core can be rejected, and rounds on performance and efficiency
 * cores told apart. After sizing a case and before its first round, [[CleanBatches]] batches of each unit's baseline
 * alone, each row after a probe, are its clean baselines: work that both baselines of an occurrence carry in most
 * rounds cannot move them. Before the first case, the process warms up (`warmUntilSettled`): a probe and an anchor
 * occurrence per step until the probe's level settles, so the first case's rounds meet the probe at the speed the last
 * case's do; only how the warm-up ended is printed.
 *
 * The harness prints raw rounds; `tools/gas/ratios.py` does the statistics (nets, baseline agreement, probe
 * rejection, clustering by core speed, medians with bootstrap intervals, the cross-check against the reference,
 * agreement across processes). The Rust harness (`lang/rust/jlvm/examples/gas_ratios.rs`) reads the same cases
 * (`export`) and runs the same rounds; it also times the allocator's deferred work after each batch, which the JVM
 * leaves to its collector.
 *
 * `tools/sbt "benchmarks/Test/runMain xyz.kd5ujc.benchmarks.GasRatios export <file>"`;
 * `... GasRatios measure [rounds] [regex] [cases file]`, in the reference configuration ([[Reference]]) and several
 * processes: `tools/gas/calibrate.sh` runs both harnesses as the schedule's prices are derived, a group of cases (a
 * `tools/gas/shape.py` suite, or the cases no suite names) at a time, each from its own cases file, so a process holds
 * that group's live set alone.
 */
object GasRatios extends IOApp {

  /** No starvation checker: it is a fiber of its own, and nothing but the timed rounds may run while they do. */
  override def runtimeConfig: IORuntimeConfig = super.runtimeConfig.copy(cpuStarvationCheckInitialDelay = Duration.Inf)

  /** The thread every timed round runs on, alone: no other fiber is ever scheduled there. */
  private val dedicated: Resource[IO, ExecutionContext] =
    Resource.make(IO(Executors.newSingleThreadExecutor()))(e => IO(e.shutdown())).map(ExecutionContext.fromExecutor)

  /**
   * Schedule v3's operation charges alone: an evaluation case times a compiled program on a value, never the reading of
   * an input or the encoding of a result, so its charge holds none of the input and result charges. The `io` cases
   * time that work, each charged its adjustment.
   */
  private[benchmarks] val unlimited = Config(limit = GasLimit.Max, schedule = GasSchedule.V3.copy(io = None))

  /**
   * The program a data case evaluates its data with (`gas_ratios.rs`'s `DATA_READER`): the whole data, `""`, returned
   * as read. Its run is one read, charged alike whatever the data, and at [[unlimited]]'s schedule its result is not
   * measured, so a data case's evaluation and its baseline's differ in the data's read alone.
   */
  private[benchmarks] val DataReader: String = """{"var":""}"""

  enum Error {
    case InvalidAdjustment(value: Preview)
    case InvalidWork(value: Preview)
    case FieldCount(actual: Int)
    case Program(name: String, cause: JlvmError)
    case Baseline(name: String, cause: JlvmError)
    case Input(name: String, cause: DedupInputs.Error)
    case Hex(name: String, value: Preview)
    case UnusedData(name: String, work: Work, value: Preview)
    case RecipeWork(name: String, work: Work)
    case Unevaluated(name: String, cause: JlvmError)
    case UnequalRuns(name: String, program: Long, baseline: Long)
    case Reader(name: String, cause: JlvmError)
    case Refused(name: String, cause: Refusal)
    case FailedBaseline(name: String, cause: JlvmError)
    case ChargeRange(name: String)
    case DedupGroup(name: String, group: Preview)
    case UnexpectedDedup(name: String, expected: Either[JlvmError, CanonicalValue], actual: Either[JlvmError, CanonicalValue])
    case HeapArgument(value: Preview)
    case RoundsArgument(value: Preview)
    case WarmUpArgument(value: Preview)
    case WarmUpLevel(level: Double)
    case MissingUnits(cases: Int)
    case DuplicateNames(names: List[String])
  }

  final case class Failure(error: Error) extends RuntimeException(error.toString)

  private[benchmarks] def parseCase(line: String): Either[Error, GasCase] =
    line.split("\\t", -1).toList match {
      case name :: group :: adjust :: program :: baseline :: data :: work :: Nil =>
        for {
          a <- adjust.toLongOption.toRight(Error.InvalidAdjustment(Preview.of(adjust)))
          w <- Work.fromWire(work).toRight(Error.InvalidWork(Preview.of(work)))
        } yield GasCase(name, group, program, baseline, data, a, w)
      case fields => Left(Error.FieldCount(fields.size))
    }

  /** Each batch of a unit takes at least this long. */
  val Target: Double = 2.5e5

  /** The raw format `ratios.py` reads (`PROTOCOL` in `gas_ratios.rs`). */
  val Protocol: String = "gross 4"

  /** Clean baseline batches of each unit before a case's first round (`CLEAN_BATCHES` in `gas_ratios.rs`). */
  val CleanBatches: Int = 15

  /**
   * Untimed probes before a case's clean rows (`PROBE_WARMUP` in `gas_ratios.rs`), so the clean rows' probes run at the
   * speed the rounds' do after the case's sizing: HotSpot first compiles the probe after a few hundred calls (about 300
   * on the local run, where 256 left the clean rows' probes 6-50% slow); the process's warm-up ([[WarmUpFloor]]) covers
   * its later step.
   */
  val ProbeWarmup: Int = 1024

  /**
   * The process's warm-up before its first case (`WARM_UP_*` in `gas_ratios.rs`): steps of a probe and an anchor
   * occurrence, judged a window of this many steps at a time by the window's median probe ([[level]]).
   */
  val WarmUpWindow: Int = 1024

  /**
   * The warm-up's floor, in windows: HotSpot compiled the probe at the speed it keeps only after about 5,500 calls on
   * the local run (its level stepped from 258 to 229 and then to 222 µs over the first four cases, 15-20 s), so the
   * warm-up calls it three times that often, about 16 s, before it may settle.
   */
  val WarmUpFloor: Int = 16

  /** The windows each side of the stability test ([[settling]]). */
  val WarmUpWindows: Int = 4

  /** How far, in percent, the last [[WarmUpWindows]] windows' level may move from the level of the ones before. */
  val WarmUpPercent: Int = 1

  /**
   * The warm-up's cap (ns): a probe that has not settled in a window that ended by then is recorded as capped, and
   * `ratios.py` flags the process. The cap is checked as each window ends, so a warm-up overruns it by less than one
   * window (about 1 s).
   */
  val WarmUpCap: Long = 120_000_000_000L

  /** How a process's warm-up ended (its `W` row): its probe settled after the floor, or the cap came first. */
  enum Settling(val label: String) {
    case Settled extends Settling("settled")
    case Capped extends Settling("capped")
  }

  /** A process's warm-up: how it ended, its steps, its nanoseconds and the level its last windows reached. */
  final case class WarmedUp(settling: Settling, steps: Long, nanos: Long, level: Double) {
    def row: String = s"W\t${settling.label}\t$steps\t$nanos\t${tenths(level)}"
  }

  /**
   * A number of a raw row, with one decimal, as `gas_ratios.rs` prints it and `ratios.py` reads it: in the root locale,
   * whatever the JVM's default, so no locale's decimal comma or digits reach a row.
   */
  private[benchmarks] def tenths(x: Double): String = "%.1f".formatLocal(Locale.ROOT, x)

  /** A median: the upper of the middle two of an even count (`level` in `gas_ratios.rs`). */
  private[benchmarks] def level(xs: Vector[Double]): Double = xs.sorted.apply(xs.size / 2)

  /**
   * Whether a warm-up whose windows had these levels (each its probes' [[level]]) is done when its last window ends,
   * `elapsed` ns after it began, and how (`settling` in `gas_ratios.rs`): settled when that window ended by the cap,
   * after at least [[WarmUpFloor]] windows, and the level of the last [[WarmUpWindows]] is within [[WarmUpPercent]]%
   * of the level of the ones before (a level of window levels, so one slow window cannot hold it back); capped when it
   * ended at or after the cap without settling; still warming (None) otherwise. The levels are whole nanoseconds, so
   * the comparison is exact.
   */
  private[benchmarks] def settling(levels: Vector[Double], elapsed: Long): Option[Settling] = {
    val (before, last) = levels.takeRight(2 * WarmUpWindows).splitAt(WarmUpWindows)
    val stable = levels.size >= WarmUpFloor && last.size == WarmUpWindows &&
      100 * (level(last) - level(before)).abs <= WarmUpPercent * level(before)
    Option
      .when(stable && elapsed <= WarmUpCap)(Settling.Settled)
      .orElse(Option.when(elapsed >= WarmUpCap)(Settling.Capped))
  }

  /**
   * The JVM configuration prices are derived under (docs/specs/jlvm.md §7): one CPU, a fixed 4 GiB heap touched in
   * full at start, and the serial collector, so every collection runs on the measuring core, inside the round of the
   * allocation that caused it. `measure` refuses to run in any other. A capacity measurement may declare another fixed
   * heap ([[Heap]]); its output then names that heap, never the reference's.
   */
  object Reference {
    val Heap: Heap = GasRatios.Heap(4)
    val Collectors: Set[String] = Set("Copy", "MarkSweepCompact")
    val JavaFeature: Int = 21
    def flags(heap: Heap): List[String] = List(s"-Xms${heap.gib}g", s"-Xmx${heap.gib}g", "-XX:+UseSerialGC", "-XX:+AlwaysPreTouch")

    /**
     * What the configuration check reads: the JVM's effective settings (whatever flags set them, in whatever order),
     * its collectors, and the CPUs the process may run on.
     */
    final case class Settings(
      javaFeature:          Int,
      initialHeap:          Long,
      maxHeap:              Long,
      preTouch:             Boolean,
      serial:               Boolean,
      activeProcessorCount: Long,
      collectors:           Set[String],
      allowedCpus:          Option[Int]
    )

    /** The CPUs in a `Cpus_allowed_list` such as `4` or `0-3,8`, or None when it cannot be read. */
    def cpuCount(list: String): Option[Int] =
      list.trim
        .split(',')
        .toList
        .traverse { part =>
          part.split('-').toList.traverse(_.trim.toIntOption).flatMap {
            case List(_)              => Some(1)
            case List(a, b) if b >= a => Some(b - a + 1)
            case _                    => None
          }
        }
        .map(_.sum)

    enum Violation {
      case JavaVersion(actual: Int)
      case HeapSize(expected: Long, initial: Long, maximum: Long)
      case HeapNotPretouched
      case Collector(serial: Boolean, actual: Set[String])
      case ProcessorOverride(actual: Long)
      case CpuAffinity(actual: Option[Int])

      def message: String = this match {
        case JavaVersion(actual)                  => s"Java $actual, not $JavaFeature"
        case HeapSize(expected, initial, maximum) => s"heap $initial to $maximum bytes, not fixed at $expected"
        case HeapNotPretouched                    => "the heap is not touched at start (AlwaysPreTouch is off)"
        case Collector(_, actual)                 => s"collectors ${actual.toList.sorted.mkString(", ")}, not serial"
        case ProcessorOverride(actual)            => s"ActiveProcessorCount $actual overrides the CPU count"
        case CpuAffinity(actual)                  => s"allowed CPUs ${actual.fold("unknown")(_.toString)}, not pinned to one"
      }
    }

    final case class Verified(heap: Heap) {
      def label: String = s"${flags(heap).mkString(" ")}; Java $JavaFeature; collectors ${Collectors.toList.sorted.mkString(", ")}; 1 CPU"
    }

    final case class Rejected(violations: NonEmptyList[Violation])
        extends RuntimeException(
          s"not the reference configuration: ${violations.toList.map(_.message).mkString("; ")}"
        )

    def verify(s: Settings, heap: Heap = Heap): Either[NonEmptyList[Violation], Verified] = {
      val wrong = List(
        Option.when(s.javaFeature != JavaFeature)(Violation.JavaVersion(s.javaFeature)),
        Option.when(s.initialHeap != heap.bytes || s.maxHeap != heap.bytes)(Violation.HeapSize(heap.bytes, s.initialHeap, s.maxHeap)),
        Option.when(!s.preTouch)(Violation.HeapNotPretouched),
        Option.when(!s.serial || s.collectors != Collectors)(Violation.Collector(s.serial, s.collectors)),
        Option.when(s.activeProcessorCount != -1L)(Violation.ProcessorOverride(s.activeProcessorCount)),
        Option.when(!s.allowedCpus.contains(1))(Violation.CpuAffinity(s.allowedCpus))
      ).flatten
      NonEmptyList.fromList(wrong).toLeft(Verified(heap))
    }

    /** This JVM's effective settings: the HotSpot values the flags resolved to, and the process's CPU affinity. */
    val current: IO[Settings] = IO.blocking {
      val hotspot = ManagementFactory.getPlatformMXBean(classOf[HotSpotDiagnosticMXBean])
      def option(name: String): String = hotspot.getVMOption(name).getValue
      val affinity = Paths.get("/proc/self/status")
      val allowed = Option
        .when(Files.isReadable(affinity))(Files.readAllLines(affinity, UTF_8).asScala.toList)
        .flatMap(_.collectFirst { case l if l.startsWith("Cpus_allowed_list:") => l.stripPrefix("Cpus_allowed_list:") })
        .flatMap(cpuCount)
      Settings(
        javaFeature = Runtime.version.feature,
        initialHeap = option("InitialHeapSize").toLongOption.getOrElse(-1L),
        maxHeap = option("MaxHeapSize").toLongOption.getOrElse(-1L),
        preTouch = option("AlwaysPreTouch") == "true",
        serial = option("UseSerialGC") == "true",
        activeProcessorCount = option("ActiveProcessorCount").toLongOption.getOrElse(0L),
        collectors = ManagementFactory.getGarbageCollectorMXBeans.asScala.map(_.getName).toSet,
        allowedCpus = allowed
      )
    }

    def check(heap: Heap): IO[Either[NonEmptyList[Violation], Verified]] = current.map(verify(_, heap))
  }

  /** A fixed heap of whole GiB, from 1 to 64. */
  final case class Heap private (gib: Int) {
    def bytes: Long = gib.toLong << 30
  }

  object Heap {
    def apply(gib: Int): Heap = new Heap(gib)
    def parse(text: String): Either[Error, Heap] =
      text.toIntOption.filter(g => g >= 1 && g <= 64).map(new Heap(_)).toRight(Error.HeapArgument(Preview.of(text)))
  }

  /** Iterations of the probe: xorshift64, a dependent chain of shifts and xors, so its time is the core's speed. */
  val ProbeSteps: Int = 1 << 17

  /**
   * What a deduplication case's program must evaluate to, from its operation: `unique` its first occurrences (the
   * baseline's value), `intersect` true.
   */
  enum Expectation { case FirstOccurrences, Holds }

  /** One evaluation's work, prepared from a case's program or baseline field as its [[GasCases.Work]] reads it. */
  enum Task {
    case Evaluation(program: Compiled, data: CanonicalValue)
    case ProgramText(text: String)
    case ProgramForm(bytes: ByteVector)
    case ProgramValue(program: Program)
    case DataEncoding(bytes: ByteVector, reader: Compiled)
    case DataText(text: String, reader: Compiled)
    case Result(value: CanonicalValue)
  }

  /**
   * Why a task's work did not complete: `check` then fails with it ([[Error.Refused]]), which fails a job's check. An
   * input's read is refused whole ([[xyz.kd5ujc.jlvm.Refused]]: its error and the gas its charges took); a result, by
   * the encoding's bound.
   */
  type Refusal = xyz.kd5ujc.jlvm.Refused | Cbor.TooLarge

  /**
   * A program given as its text or its canonical encoding, read, checked and compiled as an evaluation given it reads it
   * (`Compiled.read`, docs/specs/jlvm.md §7, "The order of an evaluation"), at `config`'s limit and schedule (a timed
   * run's are [[unlimited]]'s: its length measured, each exponent or rational counted as the reader reaches it, none
   * priced), and its canonical form never built, which only a program given as a value needs.
   */
  private[benchmarks] def read(program: Input, config: Config): Either[xyz.kd5ujc.jlvm.Refused, Compiled] =
    Compiled.read(program, config.limit, config.schedule)

  /**
   * A value's digest in run `run`: its weight, then one path down the value that the run's index chooses ([[node]]): an
   * array's element at each level, then a character of a text, a byte of a byte string or a bit of a number. The
   * positions are the index in mixed radix (the first level's is the index modulo its size, the next level's the
   * quotient's modulo its own, and so on), so nothing that compiles a run can know which nodes it reads: every element,
   * its content and its position can reach a batch's sum ([[loop]], which folds runs in order), and swapping two
   * different elements changes the runs that read them. A map, whose entries are in its keys' canonical order, is read
   * by its size and weight: reading an entry descends its tree, which a baseline returning a large map (the million-key
   * `get`'s) would pay and its program would not. Each node on the path is read in bounded time (a constant, or
   * O(log32 size) for an array's or a byte string's element), so a run's read is bounded by its path's depth, whatever
   * the value's size.
   */
  private[benchmarks] def digest(v: CanonicalValue, run: Long): Long = node(v.weight, v, run)

  /**
   * `v`'s node folded into `h`, then its chosen child's ([[digest]]): a node's kind and size, the position it reads, and
   * a scalar's content there (a boolean's truth; a number's widths, sign, low 64 bits and one bit; a text's character;
   * a byte); a map's size and weight.
   */
  @tailrec
  private def node(h: Long, v: CanonicalValue, r: Long): Long = {
    val at = h * 31L
    v match {
      case CanonicalValue.CNull                    => at + 1L
      case CanonicalValue.CBool(b)                 => at + (if (b) 3L else 2L)
      case CanonicalValue.CInt(n)                  => at + 5L + number(n, r)
      case CanonicalValue.CRational(q)             => at + 7L + number(q.numerator, r) + number(q.denominator, r)
      case CanonicalValue.CText(t)                 => text(at, t, r)
      case CanonicalValue.CBytes(b) if b.isEmpty   => at + 13L
      case CanonicalValue.CBytes(b)                => at + 13L + b.size + r % b.size + b(r % b.size)
      case CanonicalValue.CArray(vs) if vs.isEmpty => at + 17L
      case CanonicalValue.CArray(vs) =>
        val k = r % vs.size
        node(at + 17L + vs.size + k, vs(k.toInt), r / vs.size)
      case m: CanonicalValue.CMap => at + 19L + m.entries.size + m.weight
    }
  }

  /** A number's widths and sign, its low 64 bits, and its bit at the run's position among its bit length. */
  private def number(n: BigInt, r: Long): Long =
    n.bitLength + (if (n.signum < 0) 1L else 0L) + n.toLong + (if (n.bitLength > 0 && n.testBit((r % n.bitLength).toInt)) 1L else 0L)

  /** A text's node, at `at`: its length, and its character at the run's position among its length. */
  private def text(at: Long, t: String, r: Long): Long =
    if (t.isEmpty) at + 11L else at + 11L + t.length + r % t.length + t.charAt((r % t.length).toInt)

  /** An evaluation's outcome in run `run`: its value's [[digest]], or its error's kind. */
  private[benchmarks] def outcome(result: Either[JlvmError, CanonicalValue], run: Long): Long =
    result.fold(e => 23L + e.kind.ordinal, digest(_, run))

  /**
   * An evaluation timed for its read of an input, whose run cannot fail: its value, and its gas used plus the value's
   * [[digest]]; or its error, its read's, refused whole with the gas it used.
   */
  private def completed(o: Outcome, run: Long): Either[xyz.kd5ujc.jlvm.Refused, (AnyRef, Long)] =
    o.result.bimap(xyz.kd5ujc.jlvm.Refused(_, o.gasUsed), v => (v, o.gasUsed.value + digest(v, run)))

  /**
   * `artifact` consumed whole: its identity hash, which needs the object itself, so it cannot be left unbuilt (the JVM
   * cannot scalar-replace an object whose identity is read). [[digest]] and [[program]] read a path the run chooses, so
   * what it holds, in order, reaches the batches' sum too.
   */
  private def consumed(artifact: AnyRef): Long = System.identityHashCode(artifact).toLong

  /**
   * A compiled program's digest in run `run`: its expressions along one path the run's index chooses, as [[digest]]
   * chooses one through a value, each by its kind and size (a literal by its value's [[node]]; an object expression by
   * its field count only, never its fields), so every expression the parser built but an object's fields can reach a
   * batch's sum.
   */
  private[benchmarks] def program(c: Compiled, run: Long): Long = expression(0L, c.program.expr, run)

  @tailrec
  private def expression(h: Long, e: Expr, r: Long): Long = {
    val at = h * 31L
    e match {
      case Expr.Lit(v)                          => node(at + 29L, v, r)
      case Expr.Var(_, None)                    => at + 31L
      case Expr.Var(_, Some(d))                 => node(at + 32L, d, r)
      case Expr.VarAt(path, d)                  => expression(at + 37L + d.size, path, r)
      case Expr.Apply(op, args) if args.isEmpty => at + 41L + op.ordinal
      case Expr.Apply(op, args) => expression(at + 41L + op.ordinal + args.size + r % args.size, args((r % args.size).toInt), r / args.size)
      case Expr.Spread(op, arg) => expression(at + 43L + op.ordinal, arg, r)
      case Expr.Arr(items) if items.isEmpty => at + 47L
      case Expr.Arr(items)  => expression(at + 47L + items.size + r % items.size, items((r % items.size).toInt), r / items.size)
      case Expr.Obj(fields) => at + 53L + fields.size
    }
  }

  /**
   * What `task` does in run `run`, as a number read from what the work built, so every artifact is built in full and its
   * content reaches the batches' sum: the whole artifact, [[consumed]], plus a number read from it ([[once]]): an
   * evaluation's gas used plus its outcome's digest ([[outcome]]); a compiled program's digest ([[program]]); a decoded
   * value's [[digest]]; an encoding's length and its byte at the run's position. A program is read, checked and
   * compiled as an evaluation given its text or encoding reads it ([[read]]), or evaluated as a program given as a value
   * is; data is read as an evaluation given it as an encoding or text reads it, as the data of [[DataReader]]; a result's
   * encoded length is measured as the result charge measures it, and then it is encoded, as a node returns it.
   */
  private[benchmarks] def perform(jlvm: Jlvm, task: Task, run: Long): Either[Refusal, Long] =
    once(jlvm, task, run).map { case (artifact, read) => consumed(artifact) + read }

  /**
   * Run `run` of `task`: what it built, which [[perform]] consumes whole, and the number [[perform]] reads from it. An
   * evaluation and a program's read run at `config`, [[unlimited]] for every run [[perform]] times.
   */
  private[benchmarks] def once(jlvm: Jlvm, task: Task, run: Long, config: Config = unlimited): Either[Refusal, (AnyRef, Long)] =
    task match {
      case Task.Evaluation(p, data) =>
        val o = jlvm.evaluate(p, data, Map.empty, config)
        Right((o.result.fold(identity[AnyRef], identity[AnyRef]), o.gasUsed.value + outcome(o.result, run)))
      case Task.ProgramText(text)           => read(Input.Text(text), config).map(c => (c, program(c, run)))
      case Task.ProgramForm(bytes)          => read(Input.Cbor(bytes), config).map(c => (c, program(c, run)))
      case Task.ProgramValue(p)             => completed(jlvm.evaluate(p, CanonicalValue.CNull, Map.empty, config), run)
      case Task.DataEncoding(bytes, reader) => completed(jlvm.evaluate(reader, Input.Cbor(bytes), Map.empty, config), run)
      case Task.DataText(text, reader)      => completed(jlvm.evaluate(reader, Input.Text(text), Map.empty, config), run)
      case Task.Result(v) =>
        Cbor
          .encodedLengthWithin(v, Cbor.MaxEncodedBytes)
          .flatMap(n => Cbor.encode(v).map(b => (b, n + b.size + (if (b.isEmpty) 0L else run % b.size + b(run % b.size)))))
    }

  /**
   * Both of a case's tasks completed once, and its charge taken, before any is timed: a refused task would time its
   * refusal, and a failed baseline ([[Error.FailedBaseline]]) a partial evaluation.
   */
  private[benchmarks] def preflight(jlvm: Jlvm, c: Prepared): Either[Error, Unit] =
    perform(jlvm, c.program, 0)
      .flatMap(_ => perform(jlvm, c.baseline, 0))
      .leftMap(Error.Refused(c.c.name, _))
      .flatMap(_ => c.charged(jlvm).void)

  final case class Prepared(c: GasCase, program: Task, baseline: Task, dedup: Option[Expectation]) {

    /**
     * An evaluation's charge is its gas used net of its baseline's, plus `adjust`; any other work's is `adjust`, an
     * input's read too, though it is timed as an evaluation: its program's and its baseline's runs are alike, and the
     * harness's schedule charges no input. A baseline that fails is [[Error.FailedBaseline]], with its error: its gas is
     * a partial evaluation's, so the net would charge, and its time would leave in the case's, the work after the point
     * it failed at. Outside 64 signed bits the charge is [[Error.ChargeRange]] (`gas_ratios.rs` refuses both alike).
     */
    def charged(jlvm: Jlvm): Either[Error, Long] =
      (program, baseline) match {
        case (Task.Evaluation(p, pd), Task.Evaluation(b, bd)) =>
          val base = jlvm.evaluate(b, bd, Map.empty, unlimited)
          base.result.leftMap(Error.FailedBaseline(c.name, _)).flatMap { _ =>
            val total = BigInt(jlvm.evaluate(p, pd, Map.empty, unlimited).gasUsed.value) - BigInt(base.gasUsed.value) + BigInt(c.adjust)
            Either.cond(total.isValidLong, total.toLong, Error.ChargeRange(c.name))
          }
        case _ => Right(c.adjust)
      }
  }

  /**
   * `text` as hex, strictly: an even number of ASCII hex digits and nothing else (no `0x`, no whitespace), as
   * `gas_ratios.rs` reads it.
   */
  private[benchmarks] def strictHex(text: String): Option[ByteVector] =
    Option
      .when(text.length % 2 == 0 && text.forall(ch => (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))(())
      .flatMap(_ => ByteVector.fromHex(text))

  private def expectation(c: GasCase): Either[Error, Expectation] =
    Op.fromWire(c.group) match {
      case Some(Op.Unique)    => Right(Expectation.FirstOccurrences)
      case Some(Op.Intersect) => Right(Expectation.Holds)
      case _                  => Left(Error.DedupGroup(c.name, Preview.of(c.group)))
    }

  /**
   * A case's tasks. An evaluation reads its data (a deduplication recipe brings its exact expectation); a result's
   * program and baseline are evaluated here, once, against surface data; an input's work reads its fields alone (a value
   * program's parsed here, data read by [[DataReader]], compiled here), and its data must be `null`. A held program
   * that compiles is run here once too, as is its baseline: the case is charged its input's adjustment alone, so the
   * two must complete ([[Error.Unevaluated]]) and use the same gas ([[Error.UnequalRuns]]). One that does not compile
   * is its evaluation's read refusal, which `check` reports whole.
   */
  private[benchmarks] def prepare(jlvm: Jlvm)(c: GasCase): Either[Error, Prepared] = {
    def compiled(text: String, refused: JlvmError => Error) = Parser.parse(text).flatMap(Compiled(_)).leftMap(refused)
    def hex(text:      String) = strictHex(text).toRight(Error.Hex(c.name, Preview.of(text)))
    def value(p: Compiled, data: CanonicalValue) =
      jlvm.evaluate(p, data, Map.empty, unlimited).result.leftMap(Error.Unevaluated(c.name, _))
    def input = DedupInputs.read(c.data).leftMap(Error.Input(c.name, _))
    // a held program's run at the harness's schedule, which charges no input: its gas, once it compiles
    def ran(p: Program): Either[Error, Option[Long]] =
      Compiled(p) match {
        case Left(_) => Right(None)
        case Right(compiled) =>
          val o = jlvm.evaluate(compiled, CanonicalValue.CNull, Map.empty, unlimited)
          o.result.bimap(Error.Unevaluated(c.name, _), _ => Some(o.gasUsed.value))
      }
    // the program first: one that does not compile is refused by its read before its baseline is run
    def alike(p: Program, b: Program): Either[Error, Unit] =
      ran(p).flatMap {
        case None => Right(())
        case Some(pg) =>
          ran(b).flatMap {
            case Some(bg) if bg != pg => Left(Error.UnequalRuns(c.name, pg, bg))
            case _                    => Right(())
          }
      }
    def reader = compiled(DataReader, Error.Reader(c.name, _))
    // checked before the input fields are read: an input's work reads no data
    def unused[A](prepared: => Either[Error, A]) =
      Either.cond(c.data == "null", (), Error.UnusedData(c.name, c.work, Preview.of(c.data))).flatMap(_ => prepared)
    c.work match {
      case Work.Evaluate =>
        // a recipe's group first, from its prefix alone, then the programs, then the data
        for {
          dedup    <- if (DedupInputs.isRecipe(c.data)) expectation(c).map(Some(_)) else Right(None)
          program  <- compiled(c.program, Error.Program(c.name, _))
          baseline <- compiled(c.baseline, Error.Baseline(c.name, _))
          data     <- input
        } yield Prepared(c, Task.Evaluation(program, data), Task.Evaluation(baseline, data), dedup)
      case Work.EncodeResult =>
        for {
          _        <- Either.cond(!DedupInputs.isRecipe(c.data), (), Error.RecipeWork(c.name, c.work))
          program  <- compiled(c.program, Error.Program(c.name, _))
          baseline <- compiled(c.baseline, Error.Baseline(c.name, _))
          data     <- input
          v        <- value(program, data)
          w        <- value(baseline, data)
        } yield Prepared(c, Task.Result(v), Task.Result(w), None)
      case Work.ParseProgram => unused(Right(Prepared(c, Task.ProgramText(c.program), Task.ProgramText(c.baseline), None)))
      case Work.ParseData    => unused(reader.map(r => Prepared(c, Task.DataText(c.program, r), Task.DataText(c.baseline, r), None)))
      // the program's field, then the baseline's, each only once the one before it reads
      case Work.DecodeProgram =>
        unused(hex(c.program).flatMap(p => hex(c.baseline).map(b => Prepared(c, Task.ProgramForm(p), Task.ProgramForm(b), None))))
      case Work.ValueProgram =>
        unused(
          for {
            p <- Parser.parse(c.program).leftMap(Error.Program(c.name, _))
            b <- Parser.parse(c.baseline).leftMap(Error.Baseline(c.name, _))
            _ <- alike(p, b)
          } yield Prepared(c, Task.ProgramValue(p), Task.ProgramValue(b), None)
        )
      case Work.DecodeData =>
        unused(
          hex(c.program).flatMap(p =>
            hex(c.baseline).flatMap(b => reader.map(r => Prepared(c, Task.DataEncoding(p, r), Task.DataEncoding(b, r), None)))
          )
        )
    }
  }

  @tailrec private def xorshift(k: Int, x: Long): Long =
    if (k == 0) x
    else {
      val a = x ^ (x << 13)
      val b = a ^ (a >>> 7)
      xorshift(k - 1, b ^ (b << 17))
    }

  /**
   * What `check` prints for a case: an evaluation's outcome (`ok`, `false` or its error kind), held to a deduplication
   * recipe's exact expectation; any other work's `ok`, once its program's and its baseline's work both complete. Work
   * that is refused fails the check with its typed cause: it would time a refusal, not the work it names. `check` then
   * takes the case's charge, which refuses an evaluation whose baseline fails ([[Prepared.charged]]).
   */
  /** A case's outcome as `check` prints it: `ok`, `false`, or an evaluation's error kind. */
  enum Shown {
    case Ok
    case False
    case Failed(kind: JlvmErrorKind)

    def render: String = this match {
      case Ok           => "ok"
      case False        => "false"
      case Failed(kind) => s"error ${kind.wire}"
    }
  }

  object Shown {

    /** An evaluation's result as `check` shows it: its error's kind, `false`, or any other value. */
    def of(result: Either[JlvmError, CanonicalValue]): Shown =
      result.fold(e => Failed(e.kind), v => if (v == CanonicalValue.CBool(false)) False else Ok)
  }

  private[benchmarks] def checked(jlvm: Jlvm, c: Prepared): IO[Shown] =
    (c.program, c.baseline) match {
      case (Task.Evaluation(program, data), Task.Evaluation(baseline, _)) =>
        val o = jlvm.evaluate(program, data, Map.empty, unlimited)
        val expected = c.dedup.map {
          case Expectation.FirstOccurrences => jlvm.evaluate(baseline, data, Map.empty, unlimited).result
          case Expectation.Holds            => Right(CanonicalValue.CBool(true))
        }
        expected
          .traverse_(wanted => IO.raiseWhen(wanted != o.result)(Failure(Error.UnexpectedDedup(c.c.name, wanted, o.result))))
          .as(Shown.of(o.result))
      case _ => preflight(jlvm, c).leftMap(Failure(_)).liftTo[IO].as(Shown.Ok)
    }

  /**
   * `n` runs (`run`, given each run's number), folding what each returns in order (`sink * 31 + value`, wrapping), or
   * the first refusal (none after the preflight: the work is fixed). The fold weighs each run by its place, so the order
   * of the runs' values reaches the result: a swap that raises one run's digest and lowers another's by as much, which a
   * sum would cancel, changes it, unless the weighted difference wraps to zero in 64 bits.
   */
  private[benchmarks] def loop(n: Int)(run: Int => Either[Refusal, Long]): Either[Refusal, Long] = {
    @tailrec def go(i: Int, sink: Long): Either[Refusal, Long] =
      if (i >= n) Right(sink)
      else
        run(i) match {
          case Right(v) => go(i + 1, sink * 31L + v)
          case Left(e)  => Left(e)
        }
    go(0, 0L)
  }

  private def timed(work: => Long): IO[(Long, Long)] =
    IO(work).timed.map { case (duration, sink) => (duration.toNanos, sink) }

  /** The JVM's collectors, looked up once: reading their counts is then two calls, cheap enough to time. */
  final case class Collectors(beans: List[GarbageCollectorMXBean]) {
    def count: IO[Long] = IO(beans.foldLeft(0L)(_ + _.getCollectionCount))
  }

  private val collectors: IO[Collectors] = IO(Collectors(ManagementFactory.getGarbageCollectorMXBeans.asScala.toList))

  /**
   * The evaluator and the collectors every batch reads, and the process's [[Sink]], printed when the process ends: every
   * run's result, read from what it built, reaches output, so no run's work is dead.
   */
  final case class Bench(jlvm: Jlvm, collectors: Collectors, sink: Ref[IO, Sink])

  /**
   * The runs a process has started, which number its next run, so each batch's runs read new paths through their
   * results ([[digest]]); and every batch's sum folded in order (`total * 31 + sum`).
   */
  final case class Sink(runs: Long, total: Long)

  object Sink {
    val empty: Sink = Sink(0L, 0L)
  }

  /** One timed batch: nanoseconds per evaluation, and how many collections ran inside it. */
  final case class Batch(perEval: Double, collections: Long, sink: Long) {

    /** `program settle collections`, as `ratios.py` reads it: the JVM leaves deferred work to its collector, so no settle. */
    def columns: String = s"${tenths(perEval)}\t0.0\t$collections"
  }

  /** A batch of `n` runs of `p` ([[runs]]), each run [[perform]]ed with its number. */
  private[benchmarks] def batch(b: Bench, c: Prepared, p: Task, n: Int): IO[Batch] = runs(b, c, n)(perform(b.jlvm, p, _))

  /**
   * A batch of `n` runs of `run`, numbered on from the process's last ([[Sink.runs]]): nanoseconds per run, and the
   * collections inside it. The counts are read inside the timed window, so every collection counted against a batch is
   * in its time; one timed but not counted shows in the round's own count as a collection between batches.
   */
  private[benchmarks] def runs(b: Bench, c: Prepared, n: Int)(run: Long => Either[Refusal, Long]): IO[Batch] =
    for {
      first  <- b.sink.modify(s => (s.copy(runs = s.runs + n), s.runs))
      start  <- IO.monotonic
      before <- b.collectors.count
      result <- IO(loop(n)(i => run(first + i)))
      after  <- b.collectors.count
      end    <- IO.monotonic
      sink   <- result.leftMap(e => Failure(Error.Refused(c.c.name, e))).liftTo[IO]
      _      <- b.sink.update(s => s.copy(total = s.total * 31L + sink))
    } yield Batch((end - start).toNanos.toDouble / n, after - before, sink)

  private def probe: IO[Double] = timed(xorshift(ProbeSteps, 0x9e3779b97f4a7c15L)).map(_._1.toDouble)

  /**
   * The batch size that takes at least `target` ns, doubling from 1, judged by the fastest of three batches at each
   * size (`tries`): one batch slowed by an interruption cannot stop the doubling early, and leave a case timed one
   * evaluation at a time (its timer and cold caches with it). The warm-up only needs the work done, once per size.
   */
  private def size(b: Bench, c: Prepared, p: Task, target: Double, tries: Int = 3): IO[Int] = {
    def go(n: Int): IO[Int] =
      List.fill(tries)(batch(b, c, p, n).map(_.perEval)).sequence.map(_.min).flatMap { ns =>
        if (ns * n >= target || n >= (1 << 24)) IO.pure(n) else go(n * 2)
      }
    go(1)
  }

  /** One occurrence of a unit in a round: its program, then its baseline twice. */
  final case class Occurrence(program: Batch, baseline1: Batch, baseline2: Batch) {
    def columns: String = List(program, baseline1, baseline2).map(_.columns).mkString("\t")
  }

  /** A case and its baseline, each with its batch size. */
  final case class Timed(c: Prepared, n: Int, nBase: Int) {
    def occurrence(b: Bench): IO[Occurrence] =
      (batch(b, c, c.program, n), batch(b, c, c.baseline, nBase), batch(b, c, c.baseline, nBase)).mapN(Occurrence(_, _, _))
  }

  /**
   * A `B` row's columns: the probe, then one clean batch of each unit's baseline alone, anchor, case and reference,
   * then the collections over the whole row, read before its probe and after its last batch, so one that ran between
   * a batch's timer and its own counts is seen too.
   */
  private def clean(b: Bench, units: List[Timed]): IO[String] =
    for {
      c0 <- b.collectors.count
      p  <- probe
      bs <- units.traverse(t => batch(b, t.c, t.c.baseline, t.nBase))
      c1 <- b.collectors.count
    } yield (tenths(p) :: bs.map(_.columns) ::: List((c1 - c0).toString)).mkString("\t")

  /**
   * The highest level a `W` row holds (`ratios.py`'s `WARM_UP_LEVEL_LIMIT`, 2^53): a Double holds every whole
   * nanosecond up to it, and not every one past it.
   */
  private[benchmarks] val WarmUpLevelLimit: Double = 9007199254740992.0

  /** A warm-up whose level a `W` row can hold, positive and at most [[WarmUpLevelLimit]], or the level it cannot. */
  private[benchmarks] def printable(w: WarmedUp): Either[Error, WarmedUp] =
    Either.cond(w.level > 0 && w.level <= WarmUpLevelLimit, w, Error.WarmUpLevel(w.level))

  /**
   * Before a process's first case: windows of [[WarmUpWindow]] steps, each a probe and then an anchor occurrence timed
   * as a round times it, until [[settling]] says the warm-up is done. Nothing it times is recorded but its `W` row.
   */
  private def warmUntilSettled(b: Bench, a: Timed): IO[WarmedUp] =
    IO.monotonic.flatMap { start =>
      def go(levels: Vector[Double]): IO[WarmedUp] =
        (probe <* a.occurrence(b)).replicateA(WarmUpWindow).flatMap { probes =>
          IO.monotonic.flatMap { now =>
            val ls = levels :+ level(probes.toVector)
            val elapsed = (now - start).toNanos
            settling(ls, elapsed).fold(go(ls)) { s =>
              IO.pure(WarmedUp(s, ls.size.toLong * WarmUpWindow, elapsed, level(ls.takeRight(WarmUpWindows))))
            }
          }
        }
      go(Vector.empty)
    }

  private def unit(b: Bench, c: Prepared): IO[Timed] =
    (size(b, c, c.program, Target), size(b, c, c.baseline, Target)).mapN(Timed(c, _, _))

  /** The next order bit and state of a xorshift64 generator (fixed seed: runs are repeatable in their orders). */
  private def coin(state: Long): (Boolean, Long) = { val s = xorshift(1, state); ((s >>> 33 & 1L) == 1L, s) }

  /**
   * One round: the probes (ns), then the occurrences anchor1, anchor2, case1, case2, reference, then the collections
   * over the whole round, so those that ran between batches are seen too.
   */
  private def round(b: Bench, a: Timed, x: Timed, r: Timed, anchorFirst: Boolean): IO[String] = {
    val (s1, s2) = if (anchorFirst) (a, x) else (x, a)
    for {
      c0 <- b.collectors.count
      p1 <- probe
      u1 <- s1.occurrence(b)
      u2 <- s2.occurrence(b)
      rf <- r.occurrence(b)
      v2 <- s2.occurrence(b)
      v1 <- s1.occurrence(b)
      p2 <- probe
      c1 <- b.collectors.count
    } yield {
      val (anchor, cs) = if (anchorFirst) (List(u1, v1), List(u2, v2)) else (List(u2, v2), List(u1, v1))
      (List(tenths(p1), tenths(p2)) ++ (anchor ++ cs :+ rf).map(_.columns) :+ (c1 - c0).toString).mkString("\t")
    }
  }

  private def measure(b: Bench, a: Timed, r: Timed, index: Int, c: Prepared, rounds: Int, seed: Long): IO[Long] =
    // the charge evaluates the case outside any batch: before sizing, so whatever it leaves is collected there
    (IO(c.charged(b.jlvm)).flatMap(_.leftMap(Failure(_)).liftTo[IO]), unit(b, c)).flatMapN { (charged, x) =>
      IO.println(List("C", index.toString, c.c.name, c.c.group, charged.toString, x.n.toString, x.nBase.toString).mkString("\t")) *>
      // after the case's sizing, so every unit's baseline runs compiled, and before any round it judges
      probe.replicateA_(ProbeWarmup) *>
      (0 until CleanBatches).toList.traverse_ { k =>
        clean(b, List(a, x, r)).flatMap(row => IO.println(List("B", index.toString, k.toString, row).mkString("\t")))
      } *>
      (0 until rounds).toList.foldLeftM(seed) { (state, i) =>
        val (anchorFirst, next) = coin(state)
        round(b, a, x, r, anchorFirst).flatMap { row =>
          IO.println(List("G", index.toString, i.toString, if (anchorFirst) "AXA" else "XAX", row).mkString("\t")).as(next)
        }
      }
    }

  /**
   * What runs before the timed rounds. `Chosen`: the anchor, the reference and the chosen cases. `Mixed`: every other
   * case of [[GasCases]] and of the cases file first, once each, then those, so the rounds meet the profile of a node
   * that has run every operation: a call site shared by many value kinds can compile differently once it has seen them
   * all. Its label is both its argument to `measure` and its name in the output.
   */
  enum WarmUp(val label: String) {
    case Chosen extends WarmUp("chosen")
    case Mixed extends WarmUp("mixed")
  }

  object WarmUp {
    def parse(text: String): Either[Error, WarmUp] = values.find(_.label == text).toRight(Error.WarmUpArgument(Preview.of(text)))

    /**
     * The cases a mixed warm-up runs before the units and the chosen cases, whose names are `last`, each name once:
     * `gasCases` (GasCases' own, when a cases file stands in for them; none otherwise) but those `cases` also names,
     * then `cases`, leaving out those named in `last`, which run after them.
     */
    def mixed[A](gasCases: List[A], cases: List[A], last: Set[String])(name: A => String): List[A] = {
      val held = cases.map(name).toSet
      (gasCases.filterNot(c => held(name(c))) ++ cases).filterNot(c => last(name(c)))
    }
  }

  /** Every case and baseline run for at least `nanos`: the JIT sees every operation before anything is timed. */
  private def warm(b: Bench, cs: List[Prepared], nanos: Double): IO[Unit] =
    cs.traverse_(c => size(b, c, c.program, nanos, 1) *> size(b, c, c.baseline, nanos, 1).void)

  private def readCases(path: String): IO[(Jlvm, List[GasCase])] =
    (
      Jlvm.load[IO],
      IO.blocking(Files.readAllLines(Paths.get(path), UTF_8).asScala.toList).flatMap { lines =>
        lines.filter(_.nonEmpty).traverse(parseCase).flatMap(distinct).leftMap(Failure(_)).liftTo[IO]
      }
    ).tupled

  /** Every case's name is its identity in the analysis and against a schedule's charges: no two may share one. */
  private[benchmarks] def distinct(cases: List[GasCase]): Either[Error, List[GasCase]] =
    NonEmptyList
      .fromList(cases.groupBy(_.name).collect { case (name, cs) if cs.size > 1 => name }.toList.sorted)
      .fold(cases.asRight[Error])(names => Error.DuplicateNames(names.toList).asLeft)

  private[benchmarks] def load: IO[(Jlvm, List[GasCase])] =
    for {
      jlvm  <- Jlvm.load[IO]
      secp  <- Secp256k1.load[IO]
      bls   <- Bls12381.load[IO]
      rnd   <- SecureRandom.javaSecuritySecureRandom[IO]
      all   <- GasCases.all(secp, bls, rnd, jlvm)
      cases <- distinct(all).leftMap(Failure(_)).liftTo[IO]
    } yield (jlvm, cases)

  def run(args: List[String]): IO[ExitCode] =
    args match {
      // what each case is charged, and what its program evaluates to: a case that fails early, or a check that comes
      // out false, may not time the work it names
      case "check" :: paths =>
        paths.headOption
          .fold(load)(readCases)
          .flatMap {
            case (jlvm, cases) =>
              IO.fromEither(cases.traverse(prepare(jlvm)).leftMap(Failure(_)))
                .flatMap(_.traverse_ { c =>
                  (checked(jlvm, c), c.charged(jlvm).leftMap(Failure(_)).liftTo[IO])
                    .flatMapN((shown, charged) => IO.println(s"${c.c.name}\t$charged\t${shown.render}"))
                })
          }
          .as(ExitCode.Success)
      case "export" :: path :: Nil =>
        load.flatMap {
          case (_, cases) => IO.blocking(Files.write(Paths.get(path), cases.map(_.line).mkString("", "\n", "\n").getBytes(UTF_8)))
        }.as(ExitCode.Success)
      case "measure" :: rest =>
        val filter = rest.drop(1).headOption.filter(_.nonEmpty).map(_.r)
        for {
          rounds <- rest.headOption
            .fold(101.asRight[Error])(r => r.toIntOption.filter(_ > 0).toRight(Error.RoundsArgument(Preview.of(r))))
            .leftMap(Failure(_))
            .liftTo[IO]
          heap          <- rest.drop(3).headOption.fold(Reference.Heap.asRight[Error])(Heap.parse).leftMap(Failure(_)).liftTo[IO]
          warmUp        <- rest.drop(4).headOption.fold(WarmUp.Chosen.asRight[Error])(WarmUp.parse).leftMap(Failure(_)).liftTo[IO]
          configuration <- Reference.check(heap).flatMap(_.leftMap(Reference.Rejected(_)).liftTo[IO])
          path = rest.drop(2).headOption.filter(_.nonEmpty)
          loaded <- path.fold(load)(readCases)
          (jlvm, cases) = loaded
          prepared <- IO.fromEither(cases.traverse(prepare(jlvm)).leftMap(Failure(_)))
          units <- (prepared match {
            case anchor :: reference :: _ => Right((anchor, reference))
            case fewer                    => Left(Failure(Error.MissingUnits(fewer.size)))
          }).liftTo[IO]
          (anchor, reference) = units
          chosen = prepared.zipWithIndex.drop(2).filter { case (c, _) => filter.forall(_.findFirstIn(c.c.name).isDefined) }
          last = (anchor :: reference :: chosen.map(_._1)).map(_.c.name).toSet
          mix <- warmUp match {
            case WarmUp.Chosen => IO.pure(List.empty[Prepared])
            case WarmUp.Mixed  =>
              // GasCases' own cases are built again only when a cases file stood in for them, and only those it does not
              // name are prepared: the cases measured are prepared already
              path
                .fold(IO.pure(List.empty[GasCase]))(_ => load.map(_._2))
                .map(gasCases =>
                  WarmUp.mixed(gasCases.map(_.asLeft[Prepared]), prepared.map(_.asRight[GasCase]), last)(_.fold(_.name, _.c.name))
                )
                .flatMap(cs => IO.fromEither(cs.traverse(_.fold(prepare(jlvm), _.asRight[Error])).leftMap(Failure(_))))
          }
          _ <- IO.println(
            s"# backend JVM ${System.getProperty("java.version")}; ${chosen.size} cases; $rounds rounds; probe $ProbeSteps steps"
          )
          _ <- IO.println(s"# configuration ${configuration.label}")
          _ <- IO.println(s"# warm-up ${warmUp.label}; ${mix.size} mixed cases first")
          _ <- IO.println(
            s"# protocol $Protocol; target ${Target.round} ns; warm-up of a probe and an anchor occurrence per step, in windows of $WarmUpWindow, settled after at least $WarmUpFloor windows once the median probe of the last $WarmUpWindows windows is within $WarmUpPercent% of the $WarmUpWindows before, in a window ending by ${WarmUpCap / 1000000000L} s, else capped, the cap checked as each window ends from the first; $CleanBatches clean baselines per unit after $ProbeWarmup probes before each case's rounds; program, baseline, baseline per occurrence; no settle, collections counted per batch"
          )
          // the anchor's charge first, and the reference's only once the anchor's holds (as gas_ratios.rs's `?`)
          charges <- anchor.charged(jlvm).flatMap(a => reference.charged(jlvm).map((a, _))).leftMap(Failure(_)).liftTo[IO]
          // every unit's and chosen case's work completes before anything is timed: a refused task would time its refusal
          _ <- (anchor :: reference :: chosen.map(_._1)).traverse_(c => preflight(jlvm, c).leftMap(Failure(_)).liftTo[IO])
          _ <- IO.println(s"# anchor ${charges._1}; reference ${charges._2}")
          _ <- dedicated.use { ec =>
            (for {
              g    <- collectors
              sink <- Ref.of[IO, Sink](Sink.empty)
              b = Bench(jlvm, g, sink)
              _ <- warm(b, mix ++ (anchor :: reference :: chosen.map(_._1)), 2e8)
              _ <- size(b, anchor, anchor.program, 3e9, 1)
              a <- unit(b, anchor)
              r <- unit(b, reference)
              _ <- IO.println(s"U\tanchor\t${a.n}\t${a.nBase}") *> IO.println(s"U\treference\t${r.n}\t${r.nBase}")
              // after both units are sized, before the first case: its rounds meet the probe at the speed it keeps
              w <- warmUntilSettled(b, a).flatMap(printable(_).leftMap(Failure(_)).liftTo[IO])
              _ <- IO.println(w.row)
              _ <- chosen.foldLeftM(0x2545f4914f6cdd1dL) { case (seed, (c, i)) => measure(b, a, r, i, c, rounds, seed) }
              _ <- sink.get.flatMap(s => IO.println("# sink %016x".formatLocal(Locale.ROOT, s.total)))
            } yield ()).evalOn(ec)
          }
        } yield ExitCode.Success
      case _ =>
        IO.println(
          s"usage: GasRatios export <file> | check [cases] | measure [rounds] [regex] [cases] [heap GiB] [${WarmUp.values.map(_.label).mkString("|")}]"
        ).as(ExitCode.Error)
    }
}
