package xyz.kd5ujc.benchmarks

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalValue, Cbor}
import xyz.kd5ujc.jlvm._
import xyz.kd5ujc.numerics.Ratio

import scodec.bits.ByteVector

import GasCases.{GasCase, Work}

/**
 * Cases for schedule v3's input and result rates (docs/specs/jlvm.md §7, "Inputs and results"): a node's work on an
 * evaluation's inputs (decoding a canonical encoding, parsing a program's or the data's JSON text, checking that a
 * rational is in lowest terms, converting a literal's exponent) and on its result (measuring and encoding it). Each case
 * times one piece of that work against a baseline of the same work on a small or control input, and is charged
 * schedule v3's charge for the difference at one rate ([[IoCharges.V3]]), so its measured gas over its charge is that
 * rate's multiple. The group names the rate.
 */
object IoCases {

  private val io = IoCharges.V3
  private val unlimited = Config(limit = GasLimit.Max)
  private def get[E <: FixtureFailure.Cause, A](e: Either[E, A]): A = FixtureFailure.get(e)
  private def t(s:                                 String): CanonicalValue = get(CanonicalValue.text(s))
  private def a(vs:                                Vector[CanonicalValue]): CanonicalValue = get(CanonicalValue.array(vs))
  private def int(n:                               BigInt): CanonicalValue = get(CanonicalValue.int(n))
  private def rat(n:                               BigInt, d: BigInt): CanonicalValue = get(CanonicalValue.number(get(Ratio.of(n, d))))
  private def encoded(v:                           CanonicalValue): ByteVector = get(Cbor.encode(v))
  private def render(v:                            CanonicalValue): String = get(JsonSurface.render(v))
  private def utf8(s:                              String): Long = s.getBytes(java.nio.charset.StandardCharsets.UTF_8).length.toLong

  private val Count = 1 << 18
  private val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

  /** Every 3-character key over 36 symbols: 46,656 of them. */
  private val shortKeys: Vector[String] = (for { x <- alphabet; y <- alphabet; z <- alphabet } yield s"$x$y$z").toVector

  /** `n` arrays each nesting `depth` arrays around an integer. */
  private def chains(n: Int, depth: Int): CanonicalValue =
    a(Vector.fill(n)((1 to depth).foldLeft[CanonicalValue](CInt(0))((v, _) => a(Vector(v)))))

  /**
   * A program building [[chains]]`(n, depth)` from data `{"a0": n zeros, "r": depth zeros}` a level at a time: each of
   * `depth` passes wraps every chain in one more array, so the chains' nodes are allocated level by level (breadth
   * first) rather than chain by chain, as the data's parser builds them. Its encoding is [[chains]]'s.
   */
  private val levelByLevel: String = """{"reduce":[{"var":"r"},{"map":[{"var":"accumulator"},[{"var":""}]]},{"var":"a0"}]}"""

  /** Ordinary values a node decodes, parses or encodes, about 2^18 bytes or more each: no rational, no exponent. */
  private lazy val ordinary: List[(String, CanonicalValue)] = List(
    "a map of 46,656 3-character keys"                   -> get(CanonicalValue.map(shortKeys.map(_ -> CInt(0)))),
    "a map of 1024 keys sharing a 1024-character prefix" -> GasCases.prefixedMap(1024, 1024),
    "262,144 empty arrays"                               -> a(Vector.fill(Count)(EmptyArray)),
    "262,144 empty maps"                                 -> a(Vector.fill(Count)(EmptyMap)),
    "262,144 empty texts"                                -> a(Vector.fill(Count)(t(""))),
    "262,144 nulls"                                      -> a(Vector.fill(Count)(CNull)),
    "262,144 small integers"                             -> a(Vector.tabulate(Count)(i => CInt((i % 24).toLong))),
    "65,536 64-bit integers"                             -> a(Vector.tabulate(1 << 16)(i => CInt(Long.MaxValue - i))),
    "512 4096-bit integers"                              -> a(Vector.tabulate(512)(i => int(GasCases.word(4096, i + 1)))),
    "1024 chains of 250 nested arrays"                   -> chains(1024, 250),
    "1 MiB of text"                                      -> t("a" * (1 << 20)),
    "1 MiB of bytes"                                     -> CBytes(ByteVector.fill(1L << 20)(0x5a))
  )

  /** `decode data`: a value's canonical encoding read as an evaluation reads its data, against the empty array's. */
  private def decodings: List[GasCase] = {
    val base = encoded(EmptyArray)
    ordinary.map {
      case (name, v) =>
        val bytes = encoded(v)
        GasCase(
          s"decode data: $name",
          "dataByte",
          bytes.toHex,
          base.toHex,
          "null",
          io.data(bytes.size - base.size).value,
          Work.DecodeData
        )
    }
  }

  /** `parse data`: a value's JSON surface text read as an evaluation reads its data, against `[]`. */
  private def parsings: List[GasCase] =
    ordinary.map {
      case (name, v) =>
        val text = render(v)
        GasCase(s"parse data: $name", "dataByte", text, "[]", "null", io.data(utf8(text) - utf8("[]")).value, Work.ParseData)
    }

  /** Programs within the size bound (`Program.MaxSize`, 2^18), each of one kind of node. */
  private lazy val programs: List[(String, String)] = {
    def arr(n:       Int, item: String) = List.fill(n)(item).mkString("[", ",", "]")
    def chain(depth: Int) = (1 to depth).foldLeft("1")((x, _) => s"""{"!":[$x]}""")
    List(
      "100,000 integer literals"                    -> arr(100000, "1"),
      "40,000 var reads"                            -> arr(40000, """{"var":"x"}"""),
      "20,000 additions"                            -> arr(20000, """{"+":[1,2]}"""),
      "a map expression of 32,768 3-character keys" -> shortKeys.take(1 << 15).map(k => s""""$k":1""").mkString("{", ",", "}"),
      "2000 chains of 100 negations"                -> arr(2000, chain(100))
    )
  }

  /** `parse program`: a program's text parsed and compiled, against `1`'s. */
  private def programTexts: List[GasCase] =
    programs.map {
      case (name, text) =>
        GasCase(s"parse program: $name", "programByte", text, "1", "null", io.program(utf8(text) - utf8("1")).value, Work.ParseProgram)
    }

  /** `decode program`: a program's canonical form decoded and compiled, against `1`'s. */
  private def programForms: List[GasCase] = {
    def form(text: String): ByteVector = get(Parser.parse(text).flatMap(Parser.encode))
    val base = form("1")
    programs.map {
      case (name, text) =>
        val bytes = form(text)
        GasCase(
          s"decode program: $name",
          "programByte",
          bytes.toHex,
          base.toHex,
          "null",
          io.program(bytes.size - base.size).value,
          Work.DecodeProgram
        )
    }
  }

  /**
   * A program held as a value, as the program field of a `value program` case: `program` in the branch an `if` does not
   * take, so an evaluation builds, measures and walks its canonical form and compiles it, and then runs no more of it
   * than its baseline's run does of `1`.
   */
  private[benchmarks] def held(program: String): String = s"""{"if":[false,$program,1]}"""

  /**
   * `value program`: a program held as a value ([[held]]), evaluated as a node evaluates a program it is given as a
   * value, against `1` held alike, charged its canonical form's bytes past its baseline's, and its rationals' units
   * (jlvm.md §7, "Inputs and results"). Last, 32,768 literals 0.5 against as many integers whose encoding is as long
   * (65536, a 4-byte head argument; 1/2, a tag and two head-held parts): only the rationals' charge is left.
   */
  private def programValues: List[GasCase] = {
    def form(text: String): ByteVector = get(Parser.parse(text).flatMap(Parser.encode))
    def value(name: String, group: String, program: String, baseline: String, rationals: Gas) =
      GasCase(
        s"value program: $name",
        group,
        held(program),
        held(baseline),
        "null",
        (io.program(form(held(program)).size - form(held(baseline)).size) + rationals).value,
        Work.ValueProgram
      )
    def literals(x: String) = List.fill(1 << 15)(x).mkString("[", ",", "]")
    programs.map { case (name, text) => value(name, "programByte", text, "1", Gas.Zero) } :+
    value("32,768 literals 0.5", "inputRationalLimbs2", literals("0.5"), literals("65536"), io.rational(0L, 0L) * (1L << 15))
  }

  /** A rational part's encoded width in bytes, as the rational charge reads it: a head argument's, or a bignum's. */
  private[benchmarks] def width(x: BigInt): Long = {
    val m = x.abs
    if (m < 24) 0L
    else if (m < 256) 1L
    else if (m < 65536) 2L
    else if (m < (BigInt(1) << 32)) 4L
    else if (m < (BigInt(1) << 64)) 8L
    else (m.bitLength + 7L) / 8L
  }

  /** The two consecutive Fibonacci numbers whose larger has `bits` bits: the worst case for Euclid's gcd. */
  private[benchmarks] def fibonacci(bits: Int): (BigInt, BigInt) = {
    @scala.annotation.tailrec
    def go(a: BigInt, b: BigInt): (BigInt, BigInt) = if (b.bitLength >= bits) (a, b) else go(b, a + b)
    val (a, b) = go(BigInt(1), BigInt(1))
    if (b.bitLength == bits) (b, a) else (a, b - a)
  }

  /**
   * The two consecutive Jacobsthal numbers `(J(k + 1), J(k))`, `J(k + 1) = J(k) + 2 J(k - 1)`, whose larger has `bits`
   * bits: a worst case for the binary gcd (one of many pairs that take its most iterations), which the JVM's
   * `BigInteger.gcd` and the Rust core run on operands of near-equal length. Each of its iterations subtracts, shifts
   * out one bit and leaves the pair before.
   */
  private[benchmarks] def jacobsthal(bits: Int): (BigInt, BigInt) = {
    @scala.annotation.tailrec
    def go(a: BigInt, b: BigInt): (BigInt, BigInt) = if ((b + 2 * a).bitLength > bits) (b, a) else go(b, b + 2 * a)
    go(BigInt(1), BigInt(1))
  }

  /**
   * `decode rationals`: `n` copies of the rational `p/q` decoded, against the empty array's encoding, as `decode data`
   * is. The difference is the whole decoding: reading the parts, building them and the lowest-terms check the rational
   * charge pays for. An upper bound on that work, since `dataByte` also pays for the bytes, and one that holds on
   * both backends alike (a same-length byte string decodes as a view on the JVM but as a copy in Rust, and integer pairs
   * build arrays and integers the rationals do not).
   */
  private def rationals(name: String, n: Int, p: BigInt, q: BigInt): GasCase = {
    val r = get(Ratio.of(p, q))
    val (num, den) = (r.numerator, r.denominator)
    val bytes = encoded(a(Vector.fill(n)(rat(num, den))))
    val base = encoded(EmptyArray)
    GasCase(
      s"decode rationals: $name",
      "inputRationalLimbs2",
      bytes.toHex,
      base.toHex,
      "null",
      (io.rational(width(num), width(den)) * n.toLong).value,
      Work.DecodeData
    )
  }

  /**
   * Each width's Fibonacci pair (Euclid's worst case) beside its Jacobsthal pair (a worst case of the binary gcd's),
   * charged alike: the JVM's and Rust's gcds run the binary gcd on parts this close in length. The charge counts each
   * part's bytes in whole limbs of 8, rounded up, so parts of 8k + 1 to 8k + 8 bytes are charged alike. A Jacobsthal
   * pair whose larger part is 64k bits wide has both parts 8k bytes, the widest at their charge: 520, 512 and 112 down
   * to 24 bytes here, where gas per unit is highest (16 bytes measures lower on the JVM, the higher backend). The
   * 33-byte pair and the 33,219-bit parts (4153 bytes) are the narrowest at theirs. Parts held in their heads are
   * charged the gcd limbs alone: `(2^64 - 3)/(2^63 + 3)` takes the JVM's binary gcd 63 iterations, the most for 64-bit
   * parts, 32 of them on two-int operands (a pair taking 33 times the same; `(2^63 + 1)/2^63` takes one), and its
   * negation measures a little higher on both backends. Each count keeps a case's charge near its neighbours'.
   */
  private[benchmarks] def rationalCases: List[GasCase] = {
    // `n` rationals of a pair whose larger part is `bits` wide
    def pairs(kind: String, pair: Int => (BigInt, BigInt))(n: Int, bits: Int): GasCase = {
      val (p, q) = pair(bits)
      val (count, noun) = if (n == 1) ("one", "rational") else (n.toString, "rationals")
      val width = if (bits == CanonicalValue.MaxRationalBits) "33,219" else bits.toString
      rationals(s"$count $kind $noun of $width-bit parts", n, p, q)
    }
    val jacobsthals = pairs("Jacobsthal", jacobsthal)
    val fibonaccis = pairs("Fibonacci", fibonacci)
    List(
      fibonaccis(1, CanonicalValue.MaxRationalBits),
      jacobsthals(1, CanonicalValue.MaxRationalBits),
      rationals("one hashed rational of 33,219-bit parts", 1, GasCases.word(33219, 1), GasCases.word(33219, 2)),
      jacobsthals(64, 4160),
      fibonaccis(64, 4096),
      jacobsthals(64, 4096),
      jacobsthals(768, 896),
      jacobsthals(896, 832),
      jacobsthals(1024, 768),
      jacobsthals(1152, 704),
      jacobsthals(1280, 640),
      jacobsthals(1536, 576),
      jacobsthals(1792, 512),
      jacobsthals(2048, 448),
      jacobsthals(2560, 384),
      jacobsthals(3072, 320),
      jacobsthals(3072, 258),
      fibonaccis(4096, 256),
      jacobsthals(4096, 256),
      jacobsthals(5120, 192),
      rationals("4096 rationals of 64-bit parts", 4096, (BigInt(1) << 63) + 1, BigInt(1) << 63),
      rationals("4096 rationals (2^64 - 3)/(2^63 + 3)", 4096, (BigInt(1) << 64) - 3, (BigInt(1) << 63) + 3),
      rationals("4096 rationals -(2^64 - 3)/(2^63 + 3)", 4096, 3 - (BigInt(1) << 64), (BigInt(1) << 63) + 3),
      rationals("65,536 rationals 1/3", 1 << 16, BigInt(1), BigInt(3))
    )
  }

  /**
   * `parse exponents`: 64 number literals with an exponent of `magnitude` (`literal`, as written), in a program's text
   * or the data's, against literals of the same length without one: the conversion the exponent rate pays for.
   */
  private def exponents(work: Work, literal: String, control: String, magnitude: Long): GasCase = {
    def text(x: String) = List.fill(64)(x).mkString("[", ",", "]")
    val (what, quoted) = work match {
      case Work.ParseProgram => ("program", (x: String) => s"""{"literal":${text(x)}}""")
      case _                 => ("data", (x: String) => text(x))
    }
    GasCase(
      s"parse $what: 64 literals $literal",
      "literalExponent",
      quoted(literal),
      quoted(control),
      "null",
      io.exponents(64L * magnitude).value,
      work
    )
  }

  private def exponentCases: List[GasCase] =
    List(
      exponents(Work.ParseProgram, "7e-9999", "1234567", 9999L),
      exponents(Work.ParseProgram, "7e-999", "123456", 999L),
      exponents(Work.ParseProgram, "7e-99", "12345", 99L),
      exponents(Work.ParseProgram, "7e-9", "1234", 9L),
      exponents(Work.ParseProgram, "8e9999", "123456", 9999L),
      exponents(Work.ParseData, "7e-9999", "1234567", 9999L)
    )

  /** `{"let": [[["x1", [a0, a0]]], {"let": [[["x2", [x1, x1]]], ... x<d>]}]}`: the data's `a0`, doubled `d` times. */
  private def doubled(d: Int): String = {
    def read(i: Int) = if (i == 0) """{"var":"a0"}""" else s"""{"var":"$$x$i"}"""
    (d to 1 by -1).foldLeft(read(d))((body, i) => s"""{"let":[[["x$i",[${read(i - 1)},${read(i - 1)}]]],$body]}""")
  }

  /**
   * `encode result`: a program's value, measured and encoded as a node returns it, against `null`'s. Its encoded length
   * is the value's, evaluated here as the harnesses evaluate it. Last, a binary tree of depth 17 a program builds a
   * level at a time ([[EqualityCases.LevelBuilt]]), its children taken in order or shuffled: the same value (2^18
   * bytes, about the chains'), laid out in an encoding's order or out of it. A JVM's copying collector re-lays a value
   * that survives it, as this one does from its evaluation to its encodings, in its own order.
   */
  private def results(jlvm: Jlvm): List[GasCase] = {
    def result(name: String, program: String, data: CanonicalValue): GasCase = {
      val value = get(jlvm.evaluate(get(Parser.parse(program)), data, Map.empty, unlimited).result)
      val bytes = get(Cbor.encodedLengthWithin(value, Cbor.MaxEncodedBytes))
      GasCase(
        s"encode result: $name",
        "resultByte",
        program,
        "null",
        render(data),
        io.result(value.nodes - 1L, bytes - 1L).value,
        Work.EncodeResult
      )
    }
    val sixty = a(Vector.fill(60)(rat((BigInt(1) << 62) - 1, BigInt(1) << 62)))
    // 10 doublings encode to 1.3 MB; 15 and 17, the red team's, to 41 MB and 166 MB, within the weight bound
    List(10, 15, 17).map(d => result(s"60 rationals doubled $d times", doubled(d), get(CanonicalValue.map(Vector("a0" -> sixty))))) ++
    List(
      result("an integer doubled 18 times", doubled(18), get(CanonicalValue.map(Vector("a0" -> CInt(0)))))
    ) ++ ordinary.map {
      case (name, v) => result(name, """{"var":"a0"}""", get(CanonicalValue.map(Vector("a0" -> v))))
    } ++ (result(
      "1024 chains of 250 nested arrays, built a level at a time",
      levelByLevel,
      get(CanonicalValue.map(Vector("a0" -> a(Vector.fill(1024)(CInt(0))), "r" -> a(Vector.fill(250)(CInt(0))))))
    ) :: EqualityCases.Layout.values.toList.map { layout =>
      val tree = EqualityCases.LevelBuilt(17, layout)
      result(
        s"a binary tree of depth 17 built a level at a time, children taken ${layout.how}",
        tree.build("lx").noSpaces,
        get(CanonicalValue.map(Vector("lx" -> get(JsonSurface.parse(tree.lowest())), "levels" -> get(JsonSurface.parse(tree.levels)))))
      )
    })
  }

  def all(jlvm: Jlvm): List[GasCase] =
    decodings ++ parsings ++ programTexts ++ programForms ++ programValues ++ rationalCases ++ exponentCases ++ results(jlvm)
}
