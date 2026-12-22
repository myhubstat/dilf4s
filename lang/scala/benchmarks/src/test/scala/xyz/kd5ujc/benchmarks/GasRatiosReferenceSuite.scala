package xyz.kd5ujc.benchmarks

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import cats.effect.{IO, Ref}
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalValue.CInt
import xyz.kd5ujc.core.canonical.{
  CanonicalError,
  CanonicalJson,
  CanonicalValue,
  Cbor,
  DecodeFailure,
  JsonSyntaxReason,
  Preview,
  WireProjection
}
import xyz.kd5ujc.jlvm.JlvmError.{ArithmeticReason, LimitReason, MalformedReason}
import xyz.kd5ujc.jlvm._
import xyz.kd5ujc.models.jlvm_errors.JlvmErrorKind
import xyz.kd5ujc.models.{jlvm_errors => views}
import xyz.kd5ujc.numerics.Ratio

import scodec.bits.ByteVector
import weaver.SimpleIOSuite

import GasCases.{GasCase, Work}
import GasRatios.{Reference, Task}
import GasRatios.Reference.{Settings, Violation}

/** The calibration's configuration check reads effective settings, so a later flag cannot override the reference. */
object GasRatiosReferenceSuite extends SimpleIOSuite {

  private val reference =
    Settings(
      javaFeature = 21,
      initialHeap = Reference.Heap.bytes,
      maxHeap = Reference.Heap.bytes,
      preTouch = true,
      serial = true,
      activeProcessorCount = -1L,
      collectors = Reference.Collectors,
      allowedCpus = Some(1)
    )

  test(
    "the export holds exactly 645 cases, both nested results are 1024 chains of 250 arrays, both trees [tree(17)], " +
    "the 32-segment path walks 31 levels of its data, against 1"
  ) {
    // 1024 chains in an array (a 3-byte head), each 250 one-element arrays around a zero: 251 one-byte heads, 1 + 1024
    // x 251 nodes. A result case is charged its nodes and bytes past its baseline's, `null`'s one and one
    val chains = (ByteVector(0x99, 0x04, 0x00) +: Vector.fill(1024)(ByteVector.fill(250)(0x81) :+ 0.toByte)).reduce(_ ++ _)
    // a binary tree of depth 17 over ones in a one-element array: a pair's head before each pair's halves, 2^18 bytes
    // and as many nodes
    val tree = ByteVector(0x81) ++ (1 to 17).foldLeft(ByteVector(0x01))((t, _) => ByteVector(0x82) ++ t ++ t)
    val nested = List(
      "encode result: 1024 chains of 250 nested arrays"                                                      -> (chains, 257025L),
      "encode result: 1024 chains of 250 nested arrays, built a level at a time"                             -> (chains, 257025L),
      "encode result: a binary tree of depth 17 built a level at a time, children taken in a shuffled order" -> (tree, 262144L),
      "encode result: a binary tree of depth 17 built a level at a time, children taken in order"            -> (tree, 262144L)
    )
    // `deep`'s levels: `levels` maps of the one key `d`, around 1
    def deep(levels: Int): CanonicalValue =
      (1 to levels).foldLeft[CanonicalValue](CInt(1))((v, _) => FixtureFailure.get(CanonicalValue.map(Vector("d" -> v))))
    GasRatios.load.map {
      case (jlvm, cases) =>
        // the path control's program and baseline values, each reaching into its data's `deep`
        val path = cases.filter(_.name == "node: a 32-segment path, against 2").map { c =>
          GasRatios.prepare(jlvm)(c).map { p =>
            List(p.program, p.baseline).collect {
              case Task.Evaluation(e, data) => jlvm.evaluate(e, data, Map.empty, GasRatios.unlimited).result
            }
          }
        }
        val encoded = nested.map { (n, _) =>
          n -> cases.find(_.name == n).map { c =>
            // the value the case encodes, as the measurement prepares it
            val encoding = GasRatios.prepare(jlvm)(c).map(p => Option(p.program).collect { case Task.Result(v) => Cbor.encode(v) })
            (c.adjust, c.work, encoding)
          }
        }
        // every input read is timed as an evaluation that uses the gas its baseline's does, so it is charged its
        // adjustment alone: an `if` (20), its `false` and `1` (10 each) and its untaken branch (11), or the reader's one read (70)
        val reads = cases.filter(c => Set(Work.ValueProgram, Work.DecodeData, Work.ParseData)(c.work))
        def gasUsed(t: Task): Option[Long] =
          Option(t).collect {
            case Task.ProgramValue(p)        => jlvm.evaluate(p, CanonicalValue.CNull, Map.empty, GasRatios.unlimited)
            case Task.DataEncoding(bytes, r) => jlvm.evaluate(r, Input.Cbor(bytes), Map.empty, GasRatios.unlimited)
            case Task.DataText(text, r)      => jlvm.evaluate(r, Input.Text(text), Map.empty, GasRatios.unlimited)
          }
            .map(_.gasUsed.value)
        val runs = reads.map(c => c.name -> GasRatios.prepare(jlvm)(c).map(p => (gasUsed(p.program), gasUsed(p.baseline))))
        val charges = reads.map(c => c.name -> GasRatios.prepare(jlvm)(c).flatMap(_.charged(jlvm)))
        def run(c:       GasCase) = if (c.work == Work.ValueProgram) Some(51L) else Some(70L)
        def adjust(name: String) = cases.find(_.name == name).map(c => (c.group, c.work, c.adjust))
        // what an exported case's program evaluates to
        def evaluated(name: String) =
          cases.find(_.name == name).map { c =>
            GasRatios
              .prepare(jlvm)(c)
              .map(p =>
                Option(p.program).collect { case Task.Evaluation(e, data) => jlvm.evaluate(e, data, Map.empty, GasRatios.unlimited).result }
              )
          }
        def json(text: String) = Some(Right(Some(JsonSurface.parse(text))))
        def labels(n:  Int) = (0 until n).map(i => s"t$i")
        val shapes = List(
          "100,000 integer literals",
          "40,000 var reads",
          "20,000 additions",
          "a map expression of 32,768 3-character keys",
          "2000 chains of 100 negations"
        )
        expect
          .same(645, cases.size)
          .and(
            expect.same(
              (6, 36, 13),
              (reads.count(_.work == Work.ValueProgram), reads.count(_.work == Work.DecodeData), reads.count(_.work == Work.ParseData))
            )
          )
          .and(expect.same(reads.map(c => c.name -> (run(c), run(c)).asRight[GasRatios.Error]), runs))
          .and(expect.same(reads.map(c => c.name -> c.adjust.asRight[GasRatios.Error]), charges))
          // held in an untaken branch, a program's form is charged past `1`'s as its decoding is
          .and(
            expect.same(
              shapes.map(n => adjust(s"decode program: $n").map { case (g, _, a) => (g, Work.ValueProgram, a) }),
              shapes.map(n => adjust(s"value program: $n"))
            )
          )
          // 32,768 rationals 1/2, each (8 + 0 + 0)^2 units at 5, against integers whose forms are as long
          .and(
            expect.same(
              Some(("inputRationalLimbs2", Work.ValueProgram, 5L * 64L * 32768L)),
              adjust("value program: 32,768 literals 0.5")
            )
          )
          // `cat` of a spread concatenates its texts; of one array argument, it copies the array
          .and(
            expect.same(
              List(4, 4000).flatMap(n =>
                List(json(labels(n).mkString("\"", "", "\"")), json(labels(n).map(l => s"\"$l\"").mkString("[", ",", "]")))
              ),
              List(4, 4000).flatMap(n => List(evaluated(s"cat: a spread of $n texts"), evaluated(s"cat: one array of $n texts")))
            )
          )
          .and(expect.same(List(Right(List(Right(deep(1)), Right(deep(31))))), path))
          .and(expect.same((257027L, 262144L), (chains.size, tree.size)))
          .and(
            expect.same(
              nested.map {
                case (n, (bytes, nodes)) =>
                  n -> Some((IoCharges.V3.result(nodes - 1L, bytes.size - 1L).value, Work.EncodeResult, Right(Some(Right(bytes)))))
              },
              encoded
            )
          )
    }
  }

  /**
   * Where a rational case's parts sit among the widths charged alike: `8k + 1` to `8k + 8` bytes each, in whole limbs
   * rounded up.
   */
  sealed private trait Step

  private object Step {

    /** The narrowest at its charge: a byte less in either part lowers it. */
    case object Narrowest extends Step

    /** The widest at its charge: a byte more in either part raises it. */
    case object Widest extends Step
  }

  pureTest("each Jacobsthal rational case: consecutive, coprime, that wide, charged exactly, at an end of its charge's widths") {
    // J(n) = (2^n - (-1)^n) / 3 is n - 1 bits wide, so the pair whose larger is `bits` wide is (J(bits + 1), J(bits))
    def j(n: Int): BigInt = ((BigInt(1) << n) - (if (n % 2 == 0) 1 else -1)) / 3
    val io = IoCharges.V3
    val cases = IoCases.rationalCases
    def named(name: String) = cases.find(_.name == s"decode rationals: $name")
    def decoded(c:  GasCase) = ByteVector.fromHex(c.program).map(Cbor.decode(_))
    def shown(c:    GasCase) = (c.adjust, c.group, c.work)
    // each Jacobsthal case: how many rationals, their larger part's width in bits and both parts' in bytes, the units
    // charged for them, (8 + 2⌈b/8⌉)^2 a rational whose parts are both b bytes, where its parts sit at that charge, and
    // whether a Fibonacci case of its count and width is charged alike beside it. The widest parts at the bound,
    // CanonicalValue.MaxRationalBits, are the narrowest at their charge; a part any wider is refused before any charge
    val shapes = List(
      ("one", "rational", 1, CanonicalValue.MaxRationalBits, 4153L, 1048L * 1048L, Step.Narrowest, true),
      ("64", "rationals", 64, 4160, 520L, 64L * 138L * 138L, Step.Widest, false),
      ("64", "rationals", 64, 4096, 512L, 64L * 136L * 136L, Step.Widest, true),
      ("768", "rationals", 768, 896, 112L, 768L * 36L * 36L, Step.Widest, false),
      ("896", "rationals", 896, 832, 104L, 896L * 34L * 34L, Step.Widest, false),
      ("1024", "rationals", 1024, 768, 96L, 1024L * 32L * 32L, Step.Widest, false),
      ("1152", "rationals", 1152, 704, 88L, 1152L * 30L * 30L, Step.Widest, false),
      ("1280", "rationals", 1280, 640, 80L, 1280L * 28L * 28L, Step.Widest, false),
      ("1536", "rationals", 1536, 576, 72L, 1536L * 26L * 26L, Step.Widest, false),
      ("1792", "rationals", 1792, 512, 64L, 1792L * 24L * 24L, Step.Widest, false),
      ("2048", "rationals", 2048, 448, 56L, 2048L * 22L * 22L, Step.Widest, false),
      ("2560", "rationals", 2560, 384, 48L, 2560L * 20L * 20L, Step.Widest, false),
      ("3072", "rationals", 3072, 320, 40L, 3072L * 18L * 18L, Step.Widest, false),
      ("3072", "rationals", 3072, 258, 33L, 3072L * 18L * 18L, Step.Narrowest, false),
      ("4096", "rationals", 4096, 256, 32L, 4096L * 16L * 16L, Step.Widest, true),
      ("5120", "rationals", 5120, 192, 24L, 5120L * 14L * 14L, Step.Widest, false)
    )
    val names = expect.same(
      List(
        "one Fibonacci rational of 33,219-bit parts",
        "one Jacobsthal rational of 33,219-bit parts",
        "one hashed rational of 33,219-bit parts",
        "64 Jacobsthal rationals of 4160-bit parts",
        "64 Fibonacci rationals of 4096-bit parts",
        "64 Jacobsthal rationals of 4096-bit parts",
        "768 Jacobsthal rationals of 896-bit parts",
        "896 Jacobsthal rationals of 832-bit parts",
        "1024 Jacobsthal rationals of 768-bit parts",
        "1152 Jacobsthal rationals of 704-bit parts",
        "1280 Jacobsthal rationals of 640-bit parts",
        "1536 Jacobsthal rationals of 576-bit parts",
        "1792 Jacobsthal rationals of 512-bit parts",
        "2048 Jacobsthal rationals of 448-bit parts",
        "2560 Jacobsthal rationals of 384-bit parts",
        "3072 Jacobsthal rationals of 320-bit parts",
        "3072 Jacobsthal rationals of 258-bit parts",
        "4096 Fibonacci rationals of 256-bit parts",
        "4096 Jacobsthal rationals of 256-bit parts",
        "5120 Jacobsthal rationals of 192-bit parts",
        "4096 rationals of 64-bit parts",
        "4096 rationals (2^64 - 3)/(2^63 + 3)",
        "4096 rationals -(2^64 - 3)/(2^63 + 3)",
        "65,536 rationals 1/3"
      ).map(n => s"decode rationals: $n"),
      cases.map(_.name)
    )
    shapes.foldLeft(names) {
      case (acc, (count, noun, n, bits, bytes, units, step, beside)) =>
        val width = if (bits == CanonicalValue.MaxRationalBits) "33,219" else bits.toString
        val (jacobsthal, fibonacci) =
          (named(s"$count Jacobsthal $noun of $width-bit parts"), named(s"$count Fibonacci $noun of $width-bit parts"))
        val pair = (j(bits + 1), j(bits))
        val rational = FixtureFailure.get(CanonicalValue.number(FixtureFailure.get(Ratio.of(pair._1, pair._2))))
        val value = FixtureFailure.get(CanonicalValue.array(Vector.fill(n)(rational)))
        val charged = Some((io.inputRationalLimbs2.value * units, "inputRationalLimbs2", Work.DecodeData))
        // the limbs a rational of two `bytes`-byte parts is charged for, and the charge on `l` limbs. Every part here is
        // a bignum's payload of at least 24 bytes, so one a byte wider or narrower is a bignum's too
        val limbs = 8L + 2L * ((bytes + 7L) / 8L)
        def squared(l: Long) = io.inputRationalLimbs2.value * l * l
        val placed = step match {
          case Step.Narrowest =>
            expect.same(
              (squared(limbs - 1L), squared(limbs - 1L)),
              (io.rational(bytes - 1L, bytes).value, io.rational(bytes, bytes - 1L).value)
            )
          case Step.Widest =>
            expect.same(
              (squared(limbs + 1L), squared(limbs + 1L)),
              (io.rational(bytes + 1L, bytes).value, io.rational(bytes, bytes + 1L).value)
            )
        }
        acc
          .and(expect.same(pair, IoCases.jacobsthal(bits)))
          .and(expect.same((bits, bits - 1), (pair._1.bitLength, pair._2.bitLength)))
          .and(expect.same((bytes, bytes), (IoCases.width(pair._1), IoCases.width(pair._2))))
          .and(expect.same(BigInt(1), pair._1.gcd(pair._2)))
          .and(expect.same(Some(Some(Right(value))), jacobsthal.map(decoded)))
          .and(expect.same(charged, jacobsthal.map(shown)))
          .and(expect.same(if (beside) charged else None, fibonacci.map(shown)))
          .and(expect.same(io.inputRationalLimbs2.value * units, squared(limbs) * n))
          .and(expect.same(squared(limbs), io.rational(bytes, bytes).value))
          .and(placed)
    }
  }

  pureTest("the rationals whose parts are held in their heads are charged the gcd limbs alone, 64 units each") {
    // a part of at most 8 bytes counts no limbs, whatever its head's argument width (8 bytes here, none for 1 and 3)
    val io = IoCharges.V3
    def named(name: String) = IoCases.rationalCases.find(_.name == s"decode rationals: $name")
    def shown(name: String) = named(name).map(c => (c.adjust, c.group, c.work))
    def charged(n:  Long) = Some((io.inputRationalLimbs2.value * 64L * n, "inputRationalLimbs2", Work.DecodeData))
    // (2^64 - 3)/(2^63 + 3), whose 8-byte parts take the JVM's binary gcd 63 iterations, and its negation: 4096 each
    val (high, low) = ((BigInt(1) << 64) - 3, (BigInt(1) << 63) + 3)
    def copies(numerator: BigInt) = {
      val rational = FixtureFailure.get(CanonicalValue.number(FixtureFailure.get(Ratio.of(numerator, low))))
      Some(Some(Right(FixtureFailure.get(CanonicalValue.array(Vector.fill(4096)(rational))))))
    }
    def decoded(name: String) = named(name).map(c => ByteVector.fromHex(c.program).map(Cbor.decode(_)))
    expect
      .same((8L, 8L), (IoCases.width((BigInt(1) << 63) + 1), IoCases.width(BigInt(1) << 63)))
      .and(expect.same((8L, 8L, 8L), (IoCases.width(high), IoCases.width(-high), IoCases.width(low))))
      .and(expect.same((64, 64, BigInt(1)), (high.bitLength, low.bitLength, high.gcd(low))))
      .and(expect.same((0L, 0L), (IoCases.width(BigInt(1)), IoCases.width(BigInt(3)))))
      .and(expect.same(charged(4096L), shown("4096 rationals of 64-bit parts")))
      .and(expect.same(charged(4096L), shown("4096 rationals (2^64 - 3)/(2^63 + 3)")))
      .and(expect.same(charged(4096L), shown("4096 rationals -(2^64 - 3)/(2^63 + 3)")))
      .and(expect.same(copies(high), decoded("4096 rationals (2^64 - 3)/(2^63 + 3)")))
      .and(expect.same(copies(-high), decoded("4096 rationals -(2^64 - 3)/(2^63 + 3)")))
      .and(expect.same(charged(65536L), shown("65,536 rationals 1/3")))
  }

  test("the BN254, Poseidon and Merkle path cases take their fixtures from the committed jlvm_v5.json: exactly these") {
    // the export reads the committed vectors' outcomes, so a change in their format fails here, not in a campaign's bundle
    GasCases.zk.map { cases =>
      expect.same(
        List(
          "groth16_verify: SP1 proof",
          "bn254_add: two points",
          "bn254_mul: a point and a scalar",
          "bn254_mul: G1 times a 250-bit scalar",
          "bn254_pairing: 1 pairs",
          "bn254_pairing: 2 pairs",
          "bn254_pairing: 8 pairs",
          "bn254_pairing: 64 pairs",
          "poseidon: 1 inputs",
          "poseidon: 2 inputs",
          "poseidon: 4 inputs",
          "pmt_verify: 8 siblings",
          "pmt_verify: 64 siblings",
          "pmt_verify: 256 siblings"
        ),
        cases.map(_.name)
      )
    }
  }

  pureTest("the reference configuration passes, and is named") {
    expect
      .same(Right(Reference.Verified(Reference.Heap)), Reference.verify(reference))
      .and(
        expect.same(
          "-Xms4g -Xmx4g -XX:+UseSerialGC -XX:+AlwaysPreTouch; Java 21; collectors Copy, MarkSweepCompact; 1 CPU",
          Reference.Verified(Reference.Heap).label
        )
      )
  }

  pureTest("a declared capacity heap is verified exactly and named in place of the reference's") {
    val twelve = GasRatios.Heap(12)
    val large = reference.copy(initialHeap = 12L << 30, maxHeap = 12L << 30)
    expect
      .same(Right(Reference.Verified(twelve)), Reference.verify(large, twelve))
      .and(
        expect.same(
          "-Xms12g -Xmx12g -XX:+UseSerialGC -XX:+AlwaysPreTouch; Java 21; collectors Copy, MarkSweepCompact; 1 CPU",
          Reference.Verified(twelve).label
        )
      )
      .and(
        expect.same(Left(List(Violation.HeapSize(12L << 30, 4L << 30, 4L << 30))), Reference.verify(reference, twelve).left.map(_.toList))
      )
      .and(expect.same(Left(List(Violation.HeapSize(4L << 30, 12L << 30, 12L << 30))), Reference.verify(large).left.map(_.toList)))
  }

  pureTest("a heap argument is whole GiB from 1 to 64, refused with its exact text otherwise") {
    expect
      .same(Right(GasRatios.Heap(12)), GasRatios.Heap.parse("12"))
      .and(expect.same(Right(64L << 30), GasRatios.Heap.parse("64").map(_.bytes)))
      .and(expect.same(Left(GasRatios.Error.HeapArgument(Preview.of("0"))), GasRatios.Heap.parse("0")))
      .and(expect.same(Left(GasRatios.Error.HeapArgument(Preview.of("65"))), GasRatios.Heap.parse("65")))
      .and(expect.same(Left(GasRatios.Error.HeapArgument(Preview.of("12g"))), GasRatios.Heap.parse("12g")))
  }

  pureTest("the process's warm-up settles after its floor once its last windows' level holds, and is capped otherwise") {
    import GasRatios.{settling, level, tenths, Settling, WarmedUp}
    val Cap = GasRatios.WarmUpCap
    val steady = Vector.fill(12)(100.0)
    expect
      .same(
        (1024, 16, 4, 1, 120_000_000_000L, "gross 4"),
        (GasRatios.WarmUpWindow, GasRatios.WarmUpFloor, GasRatios.WarmUpWindows, GasRatios.WarmUpPercent, Cap, GasRatios.Protocol)
      )
      .and(expect.same(3.0, level(Vector(4.0, 1.0, 3.0, 2.0))))
      .and(expect.same(2.0, level(Vector(3.0, 1.0, 2.0))))
      // before the floor: still warming, however steady, until the cap
      .and(expect.same(None, settling(Vector.fill(15)(100.0), 0L)))
      .and(expect.same(Some(Settling.Capped), settling(Vector.fill(15)(100.0), Cap)))
      .and(expect.same(Some(Settling.Settled), settling(Vector.fill(16)(100.0), 0L)))
      // the last four windows' level within 1% of the four before's, either way, exactly 1% included
      .and(expect.same(Some(Settling.Settled), settling(steady ++ Vector.fill(4)(101.0), 0L)))
      .and(expect.same(Some(Settling.Settled), settling(steady ++ Vector.fill(4)(99.0), 0L)))
      .and(expect.same(Some(Settling.Settled), settling(Vector.fill(12)(200000.0) ++ Vector.fill(4)(202000.0), 0L)))
      .and(expect.same(None, settling(Vector.fill(12)(200000.0) ++ Vector.fill(4)(202001.0), 0L)))
      .and(expect.same(None, settling(Vector.fill(12)(200000.0) ++ Vector.fill(4)(197999.0), 0L)))
      .and(expect.same(None, settling(steady ++ Vector.fill(4)(101.5), 0L)))
      .and(expect.same(None, settling(steady ++ Vector.fill(4)(98.5), 0L)))
      // one slow window of the last four does not move their level; two do
      .and(expect.same(Some(Settling.Settled), settling(steady ++ Vector(100.0, 130.0, 100.0, 100.0), 0L)))
      .and(expect.same(None, settling(steady ++ Vector(100.0, 130.0, 130.0, 100.0), 0L)))
      // a level still moving at the cap is capped; one that first holds in a window ending at the cap is settled, and
      // in one ending after it capped
      .and(expect.same(None, settling(steady ++ Vector.fill(4)(98.5), Cap - 1)))
      .and(expect.same(Some(Settling.Capped), settling(steady ++ Vector.fill(4)(98.5), Cap)))
      .and(expect.same(Some(Settling.Settled), settling(Vector.fill(16)(100.0), Cap)))
      .and(expect.same(Some(Settling.Capped), settling(Vector.fill(16)(100.0), Cap + 1)))
      .and(expect.same(List("settled", "capped"), Settling.values.toList.map(_.label)))
      .and(expect.same("W\tsettled\t16384\t16123456789\t221612.0", WarmedUp(Settling.Settled, 16384, 16123456789L, 221612.0).row))
      .and(expect.same("W\tcapped\t122880\t120000000001\t229000.0", WarmedUp(Settling.Capped, 122880, 120000000001L, 229000.0).row))
      // a raw row's numbers in the root locale: a comma-decimal locale would print the level `221612,0`, which
      // `ratios.py` refuses; the JVM's default locale is global state no test sets, so the formatter's own is pinned
      .and(expect.same("221612,0", "%.1f".formatLocal(java.util.Locale.GERMANY, 221612.0)))
      .and(expect.same(List("221612.0", "1234.6", "0.1", "1000000.0"), List(221612.0, 1234.56, 0.05, 1e6).map(tenths)))
  }

  pureTest("a warm-up's level is printed only when a W row holds it: positive and at most 2^53") {
    import GasRatios.{printable, Settling, WarmedUp, WarmUpLevelLimit}
    val most = WarmedUp(Settling.Capped, 1024L, 120000000000L, 9007199254740992.0)
    expect
      .same(9007199254740992.0, WarmUpLevelLimit)
      .and(expect.same(Right(most), printable(most)))
      .and(expect.same("W\tcapped\t1024\t120000000000\t9007199254740992.0", most.row))
      .and(expect.same(Left(GasRatios.Error.WarmUpLevel(9007199254740994.0)), printable(most.copy(level = 9007199254740994.0))))
      .and(expect.same(Left(GasRatios.Error.WarmUpLevel(0.0)), printable(most.copy(level = 0.0))))
  }

  pureTest("a warm-up argument is chosen or mixed, refused with its exact text otherwise") {
    expect
      .same(Right(GasRatios.WarmUp.Chosen), GasRatios.WarmUp.parse("chosen"))
      .and(expect.same(Right(GasRatios.WarmUp.Mixed), GasRatios.WarmUp.parse("mixed")))
      .and(expect.same(Left(GasRatios.Error.WarmUpArgument(Preview.of("Mixed"))), GasRatios.WarmUp.parse("Mixed")))
      .and(expect.same(Left(GasRatios.Error.WarmUpArgument(Preview.of(""))), GasRatios.WarmUp.parse("")))
      .and(expect.same(List("chosen", "mixed"), GasRatios.WarmUp.values.toList.map(_.label)))
      .and(
        expect.same(GasRatios.WarmUp.values.toList.map(Right(_)), GasRatios.WarmUp.values.toList.map(w => GasRatios.WarmUp.parse(w.label)))
      )
  }

  pureTest("a mixed warm-up runs each other case once by name, a cases file's own where both name it, before the last") {
    // (name, where it comes from): GasCases' own, or the cases file standing in for them
    val gasCases = List("anchor" -> "GasCases", "a" -> "GasCases", "b" -> "GasCases", "chosen" -> "GasCases", "c" -> "GasCases")
    val file = List("anchor" -> "file", "reference" -> "file", "b" -> "file", "x" -> "file", "chosen" -> "file")
    val last = Set("anchor", "reference", "chosen")
    val fromFile = GasRatios.WarmUp.mixed(gasCases, file, last)(_._1)
    val fromGasCases = GasRatios.WarmUp.mixed(Nil, gasCases, Set("anchor", "a", "chosen"))(_._1)
    expect
      .same(List("a" -> "GasCases", "c" -> "GasCases", "b" -> "file", "x" -> "file"), fromFile)
      .and(expect.same(List("b" -> "GasCases", "c" -> "GasCases"), fromGasCases))
      // with the last, every case either names is warmed, and none twice
      .and(expect.same((gasCases ++ file).map(_._1).toSet, fromFile.map(_._1).toSet ++ last))
      .and(expect.same(fromFile.size + last.size, (fromFile.map(_._1) ++ last).distinct.size))
      .and(expect.same(Nil, GasRatios.WarmUp.mixed(Nil, file, file.map(_._1).toSet)(_._1)))
  }

  /** The rate an input or result case's group names, by its work (IoCases' groups); an evaluation is charged its gas. */
  private def rate(work: Work): String =
    work match {
      case Work.ParseProgram | Work.DecodeProgram | Work.ValueProgram => "programByte"
      case Work.DecodeData | Work.ParseData                           => "dataByte"
      case Work.EncodeResult                                          => "resultByte"
      case Work.Evaluate                                              => "gas"
    }

  test("a deduplication recipe takes its exact expectation from its operation, and refuses any other group") {
    def dedupCase(group: String) =
      GasCase(s"dedup/$group", group, "{\"unique\":[{\"var\":\"a0\"}]}", "{\"var\":\"a0\"}", "dedup:int:5:ascending", 0L)
    val surface = GasCase("surface", "unique", "{\"unique\":[{\"var\":\"a0\"}]}", "{\"var\":\"a0\"}", "{\"a0\":[1,1]}", 0L)
    Jlvm.load[IO].map { jlvm =>
      val prepare = GasRatios.prepare(jlvm)
      expect
        .same(Right(Some(GasRatios.Expectation.FirstOccurrences)), prepare(dedupCase("unique")).map(_.dedup))
        .and(expect.same(Right(Some(GasRatios.Expectation.Holds)), prepare(dedupCase("intersect")).map(_.dedup)))
        .and(expect.same(Right(None), prepare(surface).map(_.dedup)))
        .and(expect.same(Left(GasRatios.Error.DedupGroup("dedup/sha256", Preview.of("sha256"))), prepare(dedupCase("sha256")).map(_.dedup)))
        .and(expect.same(Left(GasRatios.Error.DedupGroup("dedup/getKey", Preview.of("getKey"))), prepare(dedupCase("getKey")).map(_.dedup)))
    }
  }

  test("each work prepares its exact tasks, is charged its adjustment alone, and refuses data it does not read") {
    val form = Parser.parse("[1,2]").flatMap(Parser.encode).toOption.get
    val one = Parser.parse("1").flatMap(Parser.encode).toOption.get
    def io(work: Work, program: String, baseline: String, data: String = "null") =
      GasCase("io", rate(work), program, baseline, data, 17L, work)
    val reader = FixtureFailure.get(Parser.parse(GasRatios.DataReader))
    val syntax = JlvmError.Malformed(MalformedReason.Canonical(CanonicalError.JsonSyntax(1L, JsonSyntaxReason.ExpectedMemberName)))
    val (pair, unit) = (FixtureFailure.get(Parser.parse(IoCases.held("[1,2]"))), FixtureFailure.get(Parser.parse(IoCases.held("1"))))
    val division = JlvmError.Arithmetic(Op.Div, ArithmeticReason.DivisionByZero)
    Jlvm.load[IO].map { jlvm =>
      val prepare = GasRatios.prepare(jlvm)
      def tasks(c: GasCase) = prepare(c).map(p => (p.program, p.baseline))
      // a data task's input, and the program its reader compiled from: `{"var":""}`, the whole data
      def data(t: Task): Option[(Either[String, ByteVector], Program)] =
        t match {
          case Task.DataText(text, r)      => Some((Left(text), r.program))
          case Task.DataEncoding(bytes, r) => Some((Right(bytes), r.program))
          case _                           => None
        }
      def inputs(c: GasCase) = tasks(c).map { case (p, b) => (data(p), data(b)) }
      expect
        .same(Right((Task.ProgramText("[1,2]"), Task.ProgramText("1"))), tasks(io(Work.ParseProgram, "[1,2]", "1")))
        .and(expect.same(Right((Task.ProgramForm(form), Task.ProgramForm(one))), tasks(io(Work.DecodeProgram, form.toHex, one.toHex))))
        .and(
          expect.same(
            Right((Task.ProgramValue(pair), Task.ProgramValue(unit))),
            tasks(io(Work.ValueProgram, IoCases.held("[1,2]"), IoCases.held("1")))
          )
        )
        // a held program that compiles runs once here, as its baseline does: both complete, with the same gas
        .and(expect.same(Left(GasRatios.Error.UnequalRuns("io", 52L, 10L)), tasks(io(Work.ValueProgram, "[1,2]", "1"))))
        .and(expect.same(Left(GasRatios.Error.Unevaluated("io", division)), tasks(io(Work.ValueProgram, "{\"/\":[1,0]}", "1"))))
        .and(expect.same(Left(GasRatios.Error.Unevaluated("io", division)), tasks(io(Work.ValueProgram, "1", "{\"/\":[1,0]}"))))
        .and(
          expect.same(
            Right((Some((Right(ByteVector(0x80)), reader)), Some((Right(ByteVector(0x01)), reader)))),
            inputs(io(Work.DecodeData, "80", "01"))
          )
        )
        .and(expect.same(Right((Some((Left("[1]"), reader)), Some((Left("[]"), reader)))), inputs(io(Work.ParseData, "[1]", "[]"))))
        .and(
          expect.same(
            Right((Task.Result(CanonicalValue.array(Vector(CInt(3), CInt(3))).toOption.get), Task.Result(CanonicalValue.CNull))),
            tasks(io(Work.EncodeResult, "[{\"var\":\"a0\"},{\"var\":\"a0\"}]", "null", "{\"a0\":3}"))
          )
        )
        .and(expect.same(Right(Right(17L)), prepare(io(Work.DecodeData, "80", "01")).map(_.charged(jlvm))))
        .and(expect.same(Right(Right(17L)), prepare(io(Work.ParseData, "[1,2,3]", "[]")).map(_.charged(jlvm))))
        .and(expect.same(Right(Right(17L)), prepare(io(Work.EncodeResult, "[1]", "null", "{}")).map(_.charged(jlvm))))
        .and(
          expect.same(
            Right(Right(17L)),
            prepare(io(Work.ValueProgram, IoCases.held("[1,2]"), IoCases.held("1"))).map(_.charged(jlvm))
          )
        )
        // the reader's one read of the whole data, then the value's digest
        .and(
          expect.same(
            Right(Right(70L + (3L * 31L + 17L + 2L + 0L) * 31L + 5L + 3L)),
            prepare(io(Work.DecodeData, "820102", "80")).map(p => GasRatios.once(jlvm, p.program, 0).map(_._2))
          )
        )
        .and(
          expect.same(
            Left(GasRatios.Error.UnusedData("io", Work.ParseData, Preview.of("{}"))),
            tasks(io(Work.ParseData, "[1]", "[]", "{}"))
          )
        )
        .and(expect.same(Left(GasRatios.Error.Hex("io", Preview.of("8g"))), tasks(io(Work.DecodeData, "8g", "80"))))
        // the data's refusal comes first, before an input field is read
        .and(
          expect.same(Left(GasRatios.Error.UnusedData("io", Work.DecodeData, Preview.of("1"))), tasks(io(Work.DecodeData, "8g", "80", "1")))
        )
        .and(expect.same(Left(GasRatios.Error.Hex("io", Preview.of("zz"))), tasks(io(Work.DecodeProgram, one.toHex, "zz"))))
        // a value program's data first, then its program's text, then its baseline's
        .and(
          expect.same(
            Left(GasRatios.Error.UnusedData("io", Work.ValueProgram, Preview.of("{}"))),
            tasks(io(Work.ValueProgram, "{", "1", "{}"))
          )
        )
        .and(expect.same(Left(GasRatios.Error.Program("io", syntax)), tasks(io(Work.ValueProgram, "{", "{"))))
        .and(expect.same(Left(GasRatios.Error.Baseline("io", syntax)), tasks(io(Work.ValueProgram, "1", "{"))))
        // a recipe is refused from its prefix, before either program is read
        .and(
          expect.same(
            Left(GasRatios.Error.RecipeWork("io", Work.EncodeResult)),
            tasks(io(Work.EncodeResult, "{\"var\"", "null", "dedup:int:5:ascending"))
          )
        )
        .and(
          expect.same(
            Left(GasRatios.Error.Unevaluated("io", JlvmError.Arithmetic(Op.Div, ArithmeticReason.DivisionByZero))),
            tasks(io(Work.EncodeResult, "{\"/\":[1,0]}", "null", "{}"))
          )
        )
        // hex is an even number of ASCII hex digits, nothing else
        .and(
          expect.same(
            Right((Some((Right(ByteVector(0xab)), reader)), Some((Right(ByteVector(0x80)), reader)))),
            inputs(io(Work.DecodeData, "AB", "80"))
          )
        )
        .and(expect.same(Left(GasRatios.Error.Hex("io", Preview.of("0x80"))), tasks(io(Work.DecodeData, "0x80", "80"))))
        .and(expect.same(Left(GasRatios.Error.Hex("io", Preview.of("80 "))), tasks(io(Work.DecodeData, "80 ", "80"))))
        .and(expect.same(Left(GasRatios.Error.Hex("io", Preview.of("801"))), tasks(io(Work.DecodeData, "801", "80"))))
        // work that does not complete is refused with its exact typed cause, by the preflight `measure` and `check` run
        .and(
          expect.same(
            Right(
              Left(
                GasRatios.Error
                  .Refused("io", Refused(JlvmError.Malformed(MalformedReason.Data(CanonicalError.TrailingBytes(1L))), Gas.Zero))
              )
            ),
            prepare(io(Work.DecodeData, "80", "0000")).map(GasRatios.preflight(jlvm, _))
          )
        )
        .and(
          expect.same(
            Right(Left(GasRatios.Error.Refused("io", Refused(JlvmError.Limit(LimitReason.ProgramSize(Program.MaxSize)), Gas.Zero)))),
            prepare(io(Work.ParseProgram, List.fill(200000)("1").mkString("[", ",", "]"), "1")).map(GasRatios.preflight(jlvm, _))
          )
        )
        .and(expect.same(Right(Right(())), prepare(io(Work.DecodeData, "820102", "80")).map(GasRatios.preflight(jlvm, _))))
    }
  }

  test("a program case reads, checks and compiles its program as an evaluation given its text or encoding does") {
    def io(work: Work, program: String, baseline: String) = GasCase("io", "programByte", program, baseline, "null", 17L, work)
    val text = "{\"literal\":[7e-9,1]}"
    val parsed = Parser.parse(text)
    def form(program: String) = FixtureFailure.get(Parser.parse(program).flatMap(Parser.encode))
    val (half, one) = (form("[0.5,1]"), form("1"))
    def basis(c:        Either[Refused, Compiled]) = c.map(_.basis)
    def unpriced(input: Input) = GasRatios.read(input, GasRatios.unlimited)
    // V3's input charges at a limit of 1000, which pays for 4 bytes at 208: a run that reads more is refused at its
    // bytes' charge, the whole limit used; a text is measured only to its fifth byte (jlvm.md §7: `required` is
    // informative), an encoding's length is known
    val priced = Config(limit = GasLimit(Gas(1000L)), schedule = GasSchedule.V3)
    def outOfGas(bytes: Long): Either[GasRatios.Refusal, Long] = Left(Refused(JlvmError.OutOfGas(bytes * 208L, 1000L), Gas(1000L)))
    Jlvm.load[IO].flatMap { jlvm =>
      val prepare = GasRatios.prepare(jlvm)
      // what run 0 built, and the number read from it
      def once(c: GasCase): Either[GasRatios.Error, (AnyRef, Long)] =
        prepare(c).flatMap(p => GasRatios.once(jlvm, p.program, 0).leftMap(GasRatios.Error.Refused(c.name, _)))
      def read(input: Input): Either[GasRatios.Error, (AnyRef, Long)] =
        unpriced(input).bimap(GasRatios.Error.Refused("io", _), c => (c, GasRatios.program(c, 0)))
      // run 0 of a case's program and baseline at `priced`: only a task that reads at the run's limit and schedule is refused
      def pricedRuns(c: GasCase) =
        prepare(c).map(p => (GasRatios.once(jlvm, p.program, 0, priced).map(_._2), GasRatios.once(jlvm, p.baseline, 0, priced).map(_._2)))
      def checked(c: GasCase) = prepare(c).leftMap(GasRatios.Failure(_)).liftTo[IO].flatMap(GasRatios.checked(jlvm, _)).attempt
      val syntax = CanonicalError.JsonSyntax(1L, JsonSyntaxReason.ExpectedMemberName)
      (
        checked(io(Work.DecodeProgram, one.toHex, "0000")),
        checked(GasCase("io", "dataByte", "{", "[]", "null", 17L, Work.ParseData))
      ).mapN { (encoding, data) =>
        expect
          .same(parsed, unpriced(Input.Text(text)).bimap(_.error, _.program))
          // text: its bytes as given and its exponents' units, never its canonical form's length or rationals' units
          .and(expect.same(Right(ChargeBasis(20L, 0L, 9L)), basis(unpriced(Input.Text(text)))))
          // (a program held as a value is charged its canonical form's: 7/10^9's parts are 0 and 4 bytes wide, 64 units)
          .and(expect.same(64L, IoCharges.rationalUnits(0L, 4L)))
          .and(
            expect.same(
              parsed.flatMap(Parser.encode).map(f => ChargeBasis(f.size, 64L, 0L)),
              parsed.flatMap(Compiled(_)).map(_.basis)
            )
          )
          // an encoding: its bytes as given and its non-integer rationals' units, (GcdLimbs + 0 + 0)^2 for 1/2
          .and(expect.same(64L, IoCharges.rationalUnits(0L, 0L)))
          .and(expect.same(Right(ChargeBasis(half.size, 64L, 0L)), basis(unpriced(Input.Cbor(half)))))
          // at a priced limit each run is refused by its read, at its bytes' charge; `1`'s one byte of text fits, its
          // 18-byte form does not
          .and(expect.same(Gas(208L), IoCharges.V3.programByte))
          .and(expect.same(Right((outOfGas(5L), Right(29L * 31L + 5L + 3L))), pricedRuns(io(Work.ParseProgram, text, "1"))))
          .and(
            expect.same(
              Right((outOfGas(half.size), outOfGas(18L))),
              pricedRuns(io(Work.DecodeProgram, half.toHex, one.toHex))
            )
          )
          // each task's run keeps the read's compiled program whole, and reads its digest
          .and(expect.same(read(Input.Text(text)), once(io(Work.ParseProgram, text, "1"))))
          .and(expect.same(read(Input.Cbor(half)), once(io(Work.DecodeProgram, half.toHex, one.toHex))))
          .and(
            expect.same(
              List(Right(29L * 31L + 3L), Right(29L * 31L + 2L), Right(((47L + 2L + 0L) * 31L + 29L) * 31L + 5L + 3L)),
              List("true", "false", "[1,2]").map(t => once(io(Work.ParseProgram, t, "1")).map(_._2))
            )
          )
          .and(
            expect.same(
              List(Right(29L * 31L + 3L), Right(29L * 31L + 2L), Right(((47L + 2L + 0L) * 31L + 29L) * 31L + 5L + 3L)),
              List("true", "false", "[1,2]").map(t => once(io(Work.DecodeProgram, form(t).toHex, one.toHex)).map(_._2))
            )
          )
          // an input's read is refused whole, with no gas at the harness's schedule: a program's form, data's text
          .and(
            expect.same(
              Left(
                GasRatios.Failure(
                  GasRatios.Error
                    .Refused("io", Refused(JlvmError.Malformed(MalformedReason.Canonical(CanonicalError.TrailingBytes(1L))), Gas.Zero))
                )
              ),
              encoding
            )
          )
          .and(
            expect.same(
              Left(
                GasRatios.Failure(GasRatios.Error.Refused("io", Refused(JlvmError.Malformed(MalformedReason.Data(syntax)), Gas.Zero)))
              ),
              data
            )
          )
      }
    }
  }

  test("a value program is evaluated as an evaluation given a program as a value is, and data read as an evaluation reads it") {
    val pair = FixtureFailure.get(Parser.parse("[1,2]"))
    val reader = FixtureFailure.get(Parser.parse(GasRatios.DataReader).flatMap(Compiled(_)))
    // the reader's charge before the data's: its canonical form's bytes at schedule v3's 208
    val readerBytes = reader.basis.bytes * 208L
    // a limit that pays for the reader and 300 more, 6 bytes of data at 49; and one below `[1,2]`'s canonical form, 30
    // bytes at 208 (its text, 5 bytes, would fit)
    val priced = Config(limit = GasLimit(Gas(readerBytes + 300L)), schedule = GasSchedule.V3)
    val held = Config(limit = GasLimit(Gas(5000L)), schedule = GasSchedule.V3)
    def refused(required: Long, limit: Long): Either[GasRatios.Refusal, Long] =
      Left(Refused(JlvmError.OutOfGas(required, limit), Gas(limit)))
    def digest(json: String) = FixtureFailure.get(JsonSurface.parse(json).map(GasRatios.digest(_, 0)))
    def hex(text: String) =
      FixtureFailure.get(ByteVector.fromHex(text).toRight(FixtureInvariant.MalformedVector(Preview.of(text))))
    Jlvm.load[IO].map { jlvm =>
      def once(t: Task, config: Config) = GasRatios.once(jlvm, t, 0, config).map(_._2)
      expect
        .same(30L, FixtureFailure.get(Parser.encode(pair)).size)
        .and(expect.same(18L, reader.basis.bytes))
        // held: `[1,2]`'s array, its two elements and its literals, then its value's digest; at a limit below its form's
        // charge, refused at that charge, the whole limit used
        .and(expect.same(Right(10L + 11L * 2L + 10L * 2L + digest("[1,2]")), once(Task.ProgramValue(pair), GasRatios.unlimited)))
        .and(expect.same(refused(30L * 208L, 5000L), once(Task.ProgramValue(pair), held)))
        // a held program that does not compile is refused by its evaluation, whole (the fixture's `value-program`
        // refusal): a data path that starts with a name its `let` binds
        .and(
          expect.same(
            Left(Refused(JlvmError.Malformed(MalformedReason.BindingShadow(Preview.of("x"), Preview.of("x"))), Gas.Zero)),
            once(Task.ProgramValue(FixtureFailure.get(Parser.parse("""{"let":[[["x",1]],{"var":"x"}]}"""))), GasRatios.unlimited)
          )
        )
        // data: the reader's one read, then the value's digest; priced, its bytes past the 300 left are refused, as an
        // evaluation measures a text (to its seventh byte) or knows an encoding's length (8 bytes)
        .and(expect.same(Right(70L + digest("[1,2,3]")), once(Task.DataText("[1,2,3]", reader), GasRatios.unlimited)))
        .and(expect.same(refused(readerBytes + 7L * 49L, readerBytes + 300L), once(Task.DataText("[1,2,3]", reader), priced)))
        // within the limit: the reader's bytes, the data's, the read, and the result's one node and byte
        .and(
          expect.same(
            Right(readerBytes + 2L * 49L + 70L + IoCharges.V3.result(1L, 1L).value + digest("[]")),
            once(Task.DataText("[]", reader), priced)
          )
        )
        .and(
          expect.same(refused(readerBytes + 8L * 49L, readerBytes + 300L), once(Task.DataEncoding(hex("8801020304050607"), reader), priced))
        )
        .and(
          expect.same(
            Right(readerBytes + 49L + 70L + IoCharges.V3.result(1L, 1L).value + digest("[]")),
            once(Task.DataEncoding(hex("80"), reader), priced)
          )
        )
    }
  }

  test("check prints each case's outcome and refuses work that does not complete, with its typed cause") {
    def io(program: String) = GasCase("io", "dataByte", program, "80", "null", 17L, Work.DecodeData)
    Jlvm.load[IO].flatMap { jlvm =>
      val prepare = GasRatios.prepare(jlvm)
      (
        prepare(io("820102")).leftMap(GasRatios.Failure(_)).liftTo[IO].flatMap(GasRatios.checked(jlvm, _)),
        prepare(io("0000")).leftMap(GasRatios.Failure(_)).liftTo[IO].flatMap(GasRatios.checked(jlvm, _)).attempt,
        prepare(GasCase("e", "/", "{\"/\":[1,0]}", "1", "null", 0L))
          .leftMap(GasRatios.Failure(_))
          .liftTo[IO]
          .flatMap(GasRatios.checked(jlvm, _)),
        prepare(GasCase("io", "programByte", "{", "1", "null", 17L, Work.ParseProgram))
          .leftMap(GasRatios.Failure(_))
          .liftTo[IO]
          .flatMap(GasRatios.checked(jlvm, _))
          .attempt,
        prepare(GasCase("b", "/", "1", "{\"/\":[1,0]}", "null", 0L)).leftMap(GasRatios.Failure(_)).liftTo[IO].flatMap { p =>
          GasRatios.checked(jlvm, p).map((_, p.charged(jlvm), GasRatios.preflight(jlvm, p)))
        }
      ).mapN { (ok, refused, failed, malformed, baseline) =>
        val division = GasRatios.Error.FailedBaseline("b", JlvmError.Arithmetic(Op.Div, ArithmeticReason.DivisionByZero))
        expect
          .same(GasRatios.Shown.Ok, ok)
          .and(
            expect.same(
              Left(
                GasRatios.Failure(
                  GasRatios.Error
                    .Refused("io", Refused(JlvmError.Malformed(MalformedReason.Data(CanonicalError.TrailingBytes(1L))), Gas.Zero))
                )
              ),
              refused
            )
          )
          .and(expect.same(GasRatios.Shown.Failed(JlvmErrorKind.Arithmetic), failed))
          .and(expect.same("error Arithmetic", failed.render))
          // the shared fixture's first `refused:read` line, with its whole payload, which Scala's errors carry
          .and(
            expect.same(
              Left(
                GasRatios.Failure(
                  GasRatios.Error.Refused(
                    "io",
                    Refused(
                      JlvmError.Malformed(MalformedReason.Canonical(CanonicalError.JsonSyntax(1L, JsonSyntaxReason.ExpectedMemberName))),
                      Gas.Zero
                    )
                  )
                )
              ),
              malformed
            )
          )
          // a baseline that fails is refused with its whole error, by the charge `check` takes and by the preflight,
          // though its program evaluates (the shared fixture's `refused:baseline:Arithmetic` line)
          .and(expect.same((GasRatios.Shown.Ok, Left(division), Left(division)), baseline))
      }
    }
  }

  /**
   * `tools/gas/harness-cases.tsv`, which `gas_ratios.rs`'s tests read too: each line's expected outcome, parsed into
   * [[Expected]], against this harness's typed outcome, classified exhaustively.
   */
  enum Reason {
    case Adjust, Work, FieldCount, Program, Baseline, Data, DedupGroup, Hex, UnusedData, RecipeWork, Unevaluated, Reader,
      UnequalRuns
  }

  /** What an `invalid` line states beside its reason. */
  enum Detail {
    case Named

    /** A program's error, whole, in its wire form. */
    case Error(error: views.JlvmError)

    /** A held program's run and its baseline's, each one's gas. */
    case Runs(program: Long, baseline: Long)
  }

  enum Expected {
    case Checked(shown: GasRatios.Shown, charge: Long)
    case RefusedRead(name: String, error: views.JlvmError, gasUsed: Long, charge: Long)
    case RefusedBaseline(name: String, kind: JlvmErrorKind)
    case Invalid(reason: Reason, detail: Detail)
  }

  /** Why a fixture line's outcome does not read: its text, and the typed cause where a decoder gives one. */
  enum Unreadable {
    case Outcome(outcome: String, charge: String)

    /** A charge column that is neither `-` nor an optional `-` and ASCII digits, or past a Long. */
    case Charge(text: String)

    /** A gas count that is not ASCII digits alone (no sign), or past a Long. */
    case Count(text: String)
    case ErrorJson(text: String, cause: CanonicalError)
    case ErrorSchema(text: String, cause: DecodeFailure)
  }

  private val reasons: Map[String, Reason] = Map(
    "adjust"       -> Reason.Adjust,
    "work"         -> Reason.Work,
    "program"      -> Reason.Program,
    "baseline"     -> Reason.Baseline,
    "data"         -> Reason.Data,
    "dedup-group"  -> Reason.DedupGroup,
    "hex"          -> Reason.Hex,
    "unused-data"  -> Reason.UnusedData,
    "recipe-work"  -> Reason.RecipeWork,
    "unevaluated"  -> Reason.Unevaluated,
    "reader"       -> Reason.Reader,
    "unequal-runs" -> Reason.UnequalRuns
  )

  private def expected(outcome: String, charge: String, name: String): Either[Unreadable, Expected] = {
    val unreadable = Unreadable.Outcome(outcome, charge)
    def kind(text:  String) = JlvmErrorKind.fromWire(text).toRight(unreadable)
    def named(text: String) = reasons.get(text).toRight(unreadable)
    // a gas count: digits alone, as gas_ratios.rs reads it, then a Long
    def count(text: String) =
      Option.when(text.nonEmpty && text.forall(ch => ch >= '0' && ch <= '9'))(text).flatMap(_.toLongOption).toRight(Unreadable.Count(text))
    // an `invalid` line's detail: two runs' gas for unequal runs, else a program's whole error
    def detail(r: Reason, text: String): Either[Unreadable, Detail] = r match {
      case Reason.UnequalRuns =>
        text.split(":", -1).toList match {
          case List(p, b) => (count(p), count(b)).mapN(Detail.Runs(_, _))
          case _          => Left(unreadable)
        }
      case _ => view(text).map(Detail.Error(_))
    }
    // the charge column: `-` for none, else the charge, an optional `-` and ASCII digits alone, as gas_ratios.rs reads it
    val charged =
      if (charge == "-") Right(None)
      else Option.when(charge.matches("-?[0-9]+"))(charge).flatMap(_.toLongOption).map(Some(_)).toRight(Unreadable.Charge(charge))
    charged.flatMap(c =>
      (outcome.split(":", 3).toList, c) match {
        case (List("ok"), Some(c))       => Right(Expected.Checked(GasRatios.Shown.Ok, c))
        case (List("false"), Some(c))    => Right(Expected.Checked(GasRatios.Shown.False, c))
        case (List("error", k), Some(c)) => kind(k).map(k => Expected.Checked(GasRatios.Shown.Failed(k), c))
        case (List("refused", "read", cause), Some(c)) =>
          cause.split(":", 2).toList match {
            case List(gas, error) => count(gas).flatMap(g => view(error).map(Expected.RefusedRead(name, _, g, c)))
            case _                => Left(unreadable)
          }
        case (List("refused", "baseline", k), None) => kind(k).map(Expected.RefusedBaseline(name, _))
        case (List("invalid", r), None)             => named(r).map(Expected.Invalid(_, Detail.Named))
        case (List("invalid", r, text), None)       => named(r).flatMap(r => detail(r, text).map(Expected.Invalid(r, _)))
        case _                                      => Left(unreadable)
      }
    )
  }

  /** An error's whole wire form (shared/schemas/jlvm-errors.cddl), as the fixture writes it: canonical JSON. */
  private def view(text: String): Either[Unreadable, views.JlvmError] =
    CanonicalJson
      .parse(text)
      .leftMap(Unreadable.ErrorJson(text, _))
      .flatMap(views.JlvmError.codec.decoder.decode(_).leftMap(Unreadable.ErrorSchema(text, _)))

  private def wire(e: JlvmError): views.JlvmError = WireProjection[JlvmError, views.JlvmError].wire(e)

  /**
   * A refused line as the fixture states it: a program's error whole, a held program's unequal runs by their gas, any
   * other refusal by its reason.
   */
  private def invalid(e: GasRatios.Error): Option[Expected] = e match {
    case GasRatios.Error.Program(_, cause)      => Some(Expected.Invalid(Reason.Program, Detail.Error(wire(cause))))
    case GasRatios.Error.Baseline(_, cause)     => Some(Expected.Invalid(Reason.Baseline, Detail.Error(wire(cause))))
    case GasRatios.Error.Unevaluated(_, cause)  => Some(Expected.Invalid(Reason.Unevaluated, Detail.Error(wire(cause))))
    case GasRatios.Error.Reader(_, cause)       => Some(Expected.Invalid(Reason.Reader, Detail.Error(wire(cause))))
    case GasRatios.Error.UnequalRuns(_, pg, bg) => Some(Expected.Invalid(Reason.UnequalRuns, Detail.Runs(pg, bg)))
    case other                                  => reason(other).map(Expected.Invalid(_, Detail.Named))
  }

  /** A case refusal's reason; every other error is not a case's, and has none. */
  private def reason(e: GasRatios.Error): Option[Reason] = e match {
    case GasRatios.Error.InvalidAdjustment(_) => Some(Reason.Adjust)
    case GasRatios.Error.InvalidWork(_)       => Some(Reason.Work)
    case GasRatios.Error.FieldCount(_)        => Some(Reason.FieldCount)
    case GasRatios.Error.Program(_, _)        => Some(Reason.Program)
    case GasRatios.Error.Baseline(_, _)       => Some(Reason.Baseline)
    case GasRatios.Error.Input(_, _)          => Some(Reason.Data)
    case GasRatios.Error.DedupGroup(_, _)     => Some(Reason.DedupGroup)
    case GasRatios.Error.Hex(_, _)            => Some(Reason.Hex)
    case GasRatios.Error.UnusedData(_, _, _)  => Some(Reason.UnusedData)
    case GasRatios.Error.RecipeWork(_, _)     => Some(Reason.RecipeWork)
    case GasRatios.Error.Unevaluated(_, _)    => Some(Reason.Unevaluated)
    case GasRatios.Error.Reader(_, _)         => Some(Reason.Reader)
    case GasRatios.Error.UnequalRuns(_, _, _) => Some(Reason.UnequalRuns)
    case GasRatios.Error.Refused(_, _) | GasRatios.Error.FailedBaseline(_, _) | GasRatios.Error.ChargeRange(_) |
        GasRatios.Error.UnexpectedDedup(_, _, _) | GasRatios.Error.HeapArgument(_) | GasRatios.Error.RoundsArgument(_) |
        GasRatios.Error.WarmUpArgument(_) | GasRatios.Error.WarmUpLevel(_) | GasRatios.Error.MissingUnits(_) |
        GasRatios.Error.DuplicateNames(_) =>
      None
  }

  /** What this harness does with one fixture line, typed as the fixture states it. */
  private def outcome(jlvm: Jlvm, line: String): IO[Option[Expected]] =
    GasRatios.parseCase(line).flatMap(GasRatios.prepare(jlvm)) match {
      case Left(e) => IO.pure(invalid(e))
      // as `check` takes them: the outcome, then the charge
      case Right(p) =>
        GasRatios.checked(jlvm, p).attempt.map { shown =>
          (shown, p.charged(jlvm)) match {
            case (Right(shown), Right(charge)) => Some(Expected.Checked(shown, charge))
            case (Left(GasRatios.Failure(GasRatios.Error.Refused(name, r: Refused))), Right(charge)) =>
              Some(Expected.RefusedRead(name, wire(r.error), r.gasUsed.value, charge))
            case (Right(_), Left(GasRatios.Error.FailedBaseline(name, e))) => Some(Expected.RefusedBaseline(name, e.kind))
            case _                                                         => None
          }
        }
    }

  test("both harnesses read tools/gas/harness-cases.tsv alike: every line's exact outcome and charge") {
    val lines = Files.readAllLines(Paths.get("tools", "gas", "harness-cases.tsv"), UTF_8).toArray.toList.map(_.toString)
    val rows = lines.filterNot(l => l.startsWith("#") || l.isEmpty).map(_.split("\t", -1).toList)
    Jlvm.load[IO].flatMap { jlvm =>
      rows.traverse {
        // the line's expectation read first, so a line that does not read is never run
        case out :: charge :: fields =>
          val name = fields.headOption
          expected(out, charge, name.getOrElse("")).fold(
            e => IO.pure((name, e.asLeft[Expected], Option.empty[Expected])),
            want => outcome(jlvm, fields.mkString("\t")).map(got => (name, want.asRight[Unreadable], got))
          )
        case other => IO.pure((other.headOption, Unreadable.Outcome(other.mkString("\t"), "").asLeft[Expected], Option.empty[Expected]))
      }.map { results =>
        results.foldLeft(expect.same(37, results.size)) {
          case (acc, (name, want, got)) => acc.and(expect.same((name, want.map(Option(_))), (name, Right(got))))
        }
      }
    }
  }

  test("every run's whole result is consumed and a path through it read, and every batch's sum reaches the sink") {
    def eq(a1:   String) = GasCase("eq", "==", "{\"==\":[{\"var\":\"a0\"},{\"var\":\"a1\"}]}", "1", s"{\"a0\":\"abcd\",\"a1\":\"$a1\"}", 0L)
    def io(work: Work, program: String, baseline: String) = GasCase("io", rate(work), program, baseline, "null", 17L, work)
    def result(program: String) = GasCase("r", "resultByte", program, "null", "{}", 17L, Work.EncodeResult)
    val divide = GasCase("e", "/", "{\"/\":[1,0]}", "1", "null", 0L)
    Jlvm.load[IO].flatMap { jlvm =>
      val prepare = GasRatios.prepare(jlvm)
      // what run 0 built, and the number read from it
      def once(c: GasCase): Either[GasRatios.Error, (AnyRef, Long)] =
        prepare(c).flatMap(p => GasRatios.once(jlvm, p.program, 0).leftMap(GasRatios.Error.Refused(c.name, _)))
      def gas(c: GasCase): Either[GasRatios.Error, Long] =
        prepare(c).map(p =>
          p.program match {
            case Task.Evaluation(e, d) => jlvm.evaluate(e, d, Map.empty, GasRatios.unlimited).gasUsed.value
            case _                     => -1L
          }
        )
      def compiled(text: String) = Parser.parse(text).flatMap(xyz.kd5ujc.jlvm.Compiled(_)).map(GasRatios.program(_, 0))
      def runs(json:     String, n: Int) = JsonSurface.parse(json).map(x => List.tabulate(n)(r => GasRatios.digest(x, r.toLong)))
      def v(json:        String) = JsonSurface.parse(json).map(GasRatios.digest(_, 0))
      // an array with its first two elements swapped
      def swap(a: CanonicalValue): Option[CanonicalValue] =
        a match {
          case CanonicalValue.CArray(vs) if vs.sizeIs >= 2 => CanonicalValue.array(vs.updated(0, vs(1)).updated(1, vs(0))).toOption
          case _                                           => None
        }
      // the runs, of the first `n`, whose digests of an array and of it swapped differ
      def swapped(a: CanonicalValue, n: Int): Option[Set[Int]] =
        swap(a).map(b => (0 until n).filter(r => GasRatios.digest(a, r.toLong) != GasRatios.digest(b, r.toLong)).toSet)
      // a batch of `n` runs' sum of a value's digests, as `batch` folds them
      def sum(x: CanonicalValue, n: Int) = GasRatios.loop(n)(r => Right(GasRatios.digest(x, r.toLong)))
      // the batch sizes, of the powers of two up to 2^13, whose sums of an array and of it swapped differ
      def batches(a: CanonicalValue): Option[Set[Int]] =
        swap(a).map(b => (0 to 13).map(1 << _).filter(n => sum(a, n) != sum(b, n)).toSet)
      def from(n: Int) = (0 to 13).map(1 << _).filter(_ >= n).toSet
      // a deduplication recipe's array, as the harness generates it
      def generated(recipe: String): Option[CanonicalValue] =
        DedupInputs.read(recipe).toOption.flatMap {
          case m: CanonicalValue.CMap => m.entries.get("a0")
          case _                      => None
        }
      val truths: List[Either[GasRatios.Error, (AnyRef, Long)]] =
        List(Right((CanonicalValue.True, 31L + 3L)), Right((CanonicalValue.False, 31L + 2L)))
      // read as an evaluation reads data, by the reader's one read of the whole data (`varAccess`, 70)
      val readTruths = truths.map(_.map { case (v, d) => (v, 70L + d) })
      val decodedTruths = List("f5", "f4").map(h => once(io(Work.DecodeData, h, "80")))
      val parsedTruths = List("true", "false").map(t => once(io(Work.ParseData, t, "[]")))
      val encodings: List[Either[GasRatios.Error, (AnyRef, Long)]] =
        List(Right((ByteVector(0xf5), 2L + 0xf5.toByte)), Right((ByteVector(0xf4), 2L + 0xf4.toByte)))
      val encodedTruths = List("true", "false").map(t => once(result(t)))
      for {
        sink <- Ref.of[IO, GasRatios.Sink](GasRatios.Sink.empty)
        bench = GasRatios.Bench(jlvm, GasRatios.Collectors(Nil), sink)
        p      <- prepare(io(Work.DecodeData, "820102", "80")).leftMap(GasRatios.Failure(_)).liftTo[IO]
        first  <- GasRatios.batch(bench, p, p.program, 3)
        second <- GasRatios.runs(bench, p, 2)(r => Right(r))
        total  <- sink.get
      } yield
        expect
          // equal and unequal texts of one length cost the same gas; each run keeps its boolean whole and reads its truth
          .same(gas(eq("abcd")), gas(eq("abce")))
          .and(expect.same(gas(eq("abcd")).map(g => (CanonicalValue.True, g + 31L + 3L)), once(eq("abcd"))))
          .and(expect.same(gas(eq("abcd")).map(g => (CanonicalValue.False, g + 31L + 2L)), once(eq("abce"))))
          .and(
            expect.same(
              gas(divide).map(g =>
                (JlvmError.Arithmetic(Op.Div, ArithmeticReason.DivisionByZero), g + 23L + JlvmErrorKind.Arithmetic.ordinal)
              ),
              once(divide)
            )
          )
          // run 0's digest of each value: its weight, then its first node's kind, size, position and content
          .and(
            expect.same(
              Right(
                List(
                  31L + 1L,
                  31L + 3L,
                  31L + 2L,
                  31L + 5L + (1L + 1L + 1L),
                  62L + 5L + (64L + 1L + 0L + 0L),
                  62L + 7L + (1L + 1L + 1L) + (2L + 2L + 0L)
                )
              ),
              List("null", "true", "false", "1", "-18446744073709551616", "0.5").traverse(v)
            )
          )
          .and(
            expect.same(
              Right(List(124L + 11L + 3L + 0L + 'a'.toLong, 93L + 13L + 2L + 0L + 1L, (93L + 17L + 2L + 0L) * 31L + 5L + 3L)),
              List("\"abc\"", "\"0x0102\"", "[1,1]").traverse(v)
            )
          )
          .and(expect.same(Right(124L + 19L + 1L + 4L), v("{\"k\":1}")))
          // a run reads the element at its index modulo the size, then a number's bit at the quotient: order reaches it
          .and(
            expect.same(
              Right(
                List(
                  List(112L * 31L + 5L + 3L, 113L * 31L + 5L + 4L, 112L * 31L + 5L + 3L, 113L * 31L + 5L + 5L),
                  List(112L * 31L + 5L + 4L, 113L * 31L + 5L + 3L, 112L * 31L + 5L + 5L, 113L * 31L + 5L + 3L)
                )
              ),
              List("[1,2]", "[2,1]").traverse(runs(_, 4))
            )
          )
          // swapping two texts that differ at one character changes exactly the runs that read it: element r mod n,
          // character (r / n) mod length; so for the harness's own short and common-prefix texts too
          .and(expect.same(Some(Set(12, 13)), JsonSurface.parse("[\"00000000\",\"00000010\"]").toOption.flatMap(swapped(_, 16))))
          .and(
            expect.same(
              Vector("00000000", "00000001", "00000002", "00000003").traverse(CanonicalValue.text).toOption,
              generated("dedup:short:4:permuted").collect { case CanonicalValue.CArray(vs) => vs }
            )
          )
          .and(expect.same(Some(Set(28, 29)), generated("dedup:short:4:permuted").flatMap(swapped(_, 4 * 8))))
          .and(expect.same(Some(Set(4124, 4125)), generated("dedup:prefix:4:permuted").flatMap(swapped(_, 4 * 1032))))
          // and the batch's in-order fold keeps it: every batch longer than the first differing run differs (runs 12,
          // 28 and 4124), none cancels
          .and(expect.same(Some(from(13)), JsonSurface.parse("[\"00000000\",\"00000010\"]").toOption.flatMap(batches)))
          .and(expect.same(Some(from(29)), generated("dedup:short:4:permuted").flatMap(batches)))
          .and(expect.same(Some(from(4125)), generated("dedup:prefix:4:permuted").flatMap(batches)))
          // a decoded, a parsed and an encoded value, and a compiled program, each kept whole and read from its content
          .and(expect.same(readTruths, decodedTruths))
          .and(expect.same(readTruths, parsedTruths))
          .and(
            expect.same(
              List(Right(29L * 31L + 3L), Right(29L * 31L + 2L), Right(((47L + 2L + 0L) * 31L + 29L) * 31L + 5L + 3L)),
              List("true", "false", "[1,2]").map(compiled)
            )
          )
          .and(expect.same(encodings, encodedTruths))
          // a loop folds every run in order; a process numbers its runs across batches, and folds every batch's sum
          .and(expect.same(Right(((1L * 31L + 2L) * 31L + 3L) * 31L + 4L), GasRatios.loop(4)(i => Right(i + 1L))))
          .and(
            expect.same(
              Left(Refused(JlvmError.OutOfGas(1L, 0L), Gas.Zero)),
              GasRatios.loop(4)(i => if (i < 2) Right(1L) else Left(Refused(JlvmError.OutOfGas(i.toLong - 1L, 0L), Gas.Zero)))
            )
          )
          // the second batch's runs are numbers 3 and 4, after the first's three: the process does not restart them
          .and(expect.same(3L * 31L + 4L, second.sink))
          .and(expect.same(GasRatios.Sink(3L + 2L, first.sink * 31L + 3L * 31L + 4L), total))
    }
  }

  pureTest("each override has its exact ordered reference violations") {
    val g1 = Set("G1 Young Generation", "G1 Old Generation")
    val overrides = List(
      reference.copy(preTouch = false)       -> List(Violation.HeapNotPretouched),
      reference.copy(maxHeap = 5L << 30)     -> List(Violation.HeapSize(Reference.Heap.bytes, Reference.Heap.bytes, 5L << 30)),
      reference.copy(initialHeap = 2L << 30) -> List(Violation.HeapSize(Reference.Heap.bytes, 2L << 30, Reference.Heap.bytes)),
      reference
        .copy(activeProcessorCount = 1L, allowedCpus = Some(16)) -> List(Violation.ProcessorOverride(1L), Violation.CpuAffinity(Some(16))),
      reference.copy(activeProcessorCount = 1L)                  -> List(Violation.ProcessorOverride(1L)),
      reference.copy(allowedCpus = Some(16))                     -> List(Violation.CpuAffinity(Some(16))),
      reference.copy(allowedCpus = None)                         -> List(Violation.CpuAffinity(None)),
      reference.copy(serial = false, collectors = g1)            -> List(Violation.Collector(false, g1)),
      reference.copy(javaFeature = 17)                           -> List(Violation.JavaVersion(17))
    )
    overrides.foldLeft(success) {
      case (acc, (settings, expected)) => acc.and(expect.same(Left(expected), Reference.verify(settings).left.map(_.toList)))
    }
  }

  pureTest("gas case input reports the exact invalid field and preserves valid fields") {
    val valid = GasCase("name", "group", "program", "baseline", "data", -2L)
    val io = valid.copy(work = Work.EncodeResult)
    expect
      .same(Right(valid), GasRatios.parseCase(valid.line))
      .and(expect.same(Right(io), GasRatios.parseCase(io.line)))
      .and(expect.same("name\tgroup\t-2\tprogram\tbaseline\tdata\tencode-result", io.line))
      .and(expect.same(Left(GasRatios.Error.FieldCount(2)), GasRatios.parseCase("name\tgroup")))
      .and(expect.same(Left(GasRatios.Error.FieldCount(6)), GasRatios.parseCase("name\tgroup\t0\tprogram\tbaseline\tdata")))
      .and(
        expect.same(
          Left(GasRatios.Error.InvalidAdjustment(Preview.of("x"))),
          GasRatios.parseCase("name\tgroup\tx\tprogram\tbaseline\tdata\tevaluate")
        )
      )
      .and(
        expect.same(
          Left(GasRatios.Error.InvalidWork(Preview.of("encode"))),
          GasRatios.parseCase("name\tgroup\t0\tprogram\tbaseline\tdata\tencode")
        )
      )
      .and(expect.same(Work.values.toList.map(w => Work.fromWire(w.wire)), Work.values.toList.map(Some(_))))
  }

  pureTest("case names are identities: a repeated name is refused with every repeated name, sorted") {
    def named(name: String) = GasCase(name, "g", "p", "b", "d", 0L)
    val cases = List(named("b"), named("a"), named("b"), named("c"), named("a"))
    expect
      .same(Left(GasRatios.Error.DuplicateNames(List("a", "b"))), GasRatios.distinct(cases))
      .and(expect.same(Right(cases.take(2)), GasRatios.distinct(cases.take(2))))
  }

  pureTest("a CPU list counts its CPUs") {
    expect
      .same(Some(1), Reference.cpuCount("4"))
      .and(expect.same(Some(1), Reference.cpuCount(" 7\t")))
      .and(expect.same(Some(4), Reference.cpuCount("0-3")))
      .and(expect.same(Some(6), Reference.cpuCount("0-3,8,10")))
      .and(expect.same(None, Reference.cpuCount("3-1")))
      .and(expect.same(None, Reference.cpuCount("x")))
  }
}
