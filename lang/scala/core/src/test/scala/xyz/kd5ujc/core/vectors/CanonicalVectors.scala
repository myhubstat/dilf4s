package xyz.kd5ujc.core.vectors

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalWire.given
import xyz.kd5ujc.core.canonical._
import xyz.kd5ujc.core.hash._
import xyz.kd5ujc.core.vectors.VectorJson.{arr, num, obj, str}
import xyz.kd5ujc.models.canonical_vectors.CanonicalLimitEncoding
import xyz.kd5ujc.models.codec_errors.RenderError
import xyz.kd5ujc.test.{fixture, fixtureAt, unexpected}

import scodec.bits.{ByteVector, hex}

/** The conformance vectors for docs/specs/canonical-encoding.md; every SDK must reproduce them. */
object CanonicalVectors {

  val path: Path = Paths.get("shared", "vectors", "canonical_encoding_v3.json")

  private val tagName = "dilf4s/vectors/canonical/v1"
  private val tag = DomainTag(tagName).fixture
  private val sha256 = TaggedHash[Sha256](tag)

  /** JSON text inputs; each yields either an encoding and digest or an error kind. */
  val jsonInputs: List[String] = List(
    "null",
    "true",
    "false",
    "0",
    "-0",
    "1",
    "-1",
    "23",
    "24",
    "255",
    "256",
    "65535",
    "65536",
    "4294967295",
    "4294967296",
    "9007199254740991",
    "9007199254740992",
    "9007199254740993",
    "-9007199254740993",
    "18446744073709551615",
    "18446744073709551616",
    "-18446744073709551616",
    "-18446744073709551617",
    "123456789012345678901234567890123456789",
    "0.1",
    "0.5",
    "-0.375",
    "1.0",
    "1.00",
    "100e-2",
    "1e2",
    "1E-7",
    "2.5e-3",
    "3.14159265358979323846264338327950288",
    "\"\"",
    "\"a\"",
    "\"\\u00e9\"",
    "\"é\"",
    "\"\\ud83d\\ude00\"",
    // surrogate pairs across the supplementary planes, escaped and literal: U+10000, U+20000, U+10FFFF
    "\"\\ud800\\udc00\"",
    "\"\\ud840\\udc00\"",
    "\"" + new String(Character.toChars(0x20000)) + "\"",
    "\"\\udbff\\udfff\"",
    "\"" + new String(Character.toChars(0x10ffff)) + "\"",
    "{\"\\ud840\\udc00\":1,\"" + new String(Character.toChars(0x10ffff)) + "\":2}",
    "\"\\u0000\"",
    "\"\\\"\\\\/\\b\\f\\n\\r\\t\"",
    "[]",
    "[null]",
    "[1,[2,[3]]]",
    "{}",
    "{\"a\":null}",
    "{\"b\":1,\"a\":2}",
    "{\"aa\":1,\"b\":2,\"a\":3,\"é\":4,\"\\ud83d\\ude00\":5,\"\\ufb33\":6}",
    "{\"10\":null,\"1\":[],\"d\":true}",
    "[56,{\"d\":true,\"10\":null,\"1\":[]}]",
    // a 24-byte key takes a 2-byte head, so it sorts after every shorter key
    s"{\"${"a" * 24}\":1,\"${"b" * 23}\":2,\"c\":3}",
    "1e400",
    "-1e-400",
    "0e10000",
    "0.000",
    // significant digits: 10,000 is the bound, and leading zeros (of the fraction, or of the exponent) are not counted
    "1" * 10000,
    // a scale of 10,000: within the rational bound only when the denominator loses a factor (2/10^10000 = 1/(2^9999 5^10000))
    "0." + "0" * 10000 + "2e1",
    "1e0000000002",
    // integers: 33219 bits is the bound (CanonicalValue.MaxIntegerBits), for either sign, and every integer within it
    // has at most 10,000 digits, so it renders: 2^33219 - 1 and -2^33219 are the widest, 8e9999 is within it
    (IntEdge - 1).toString,
    "-" + IntEdge.toString,
    "8e9999",
    "-8e9999",
    // depth: 256 nested arrays is the limit, and an empty array or object is a level
    "[" * 255 + "[]" + "]" * 255,
    "[" * 255 + "{}" + "]" * 255,
    // JSON's four whitespace characters, around and between every token
    " \t\n\r[ \t\n\r1 \t\n\r, \t\n\r{ \t\n\r\"a\" \t\n\r: \t\n\r2 \t\n\r} \t\n\r] \t\n\r",
    // rejected
    "{\"a\":1,\"a\":2}",
    "{\"a\":null,\"a\":2}",
    "\"\\ud800\"",
    "{\"\\udc00\":1}",
    "01",
    "1.",
    ".5",
    "1e",
    "NaN",
    "Infinity",
    "[1,]",
    "{\"a\":1,}",
    "1e-2000000000",
    "[1]]",
    "\"\\u0001\"".replace("\\u0001", "\u0001"),
    "0e-10001",
    "1e10001",
    "9" * 10001,
    "0." + "1" * 10001 + "e1",
    "1e" + "1" * 10001,
    // one bit past the integer bound, for either sign, within the digit and scale bounds; 10,000 nines; 10^10000; a
    // 10,000-digit significand times 10^10000
    IntEdge.toString,
    (-IntEdge - 1).toString,
    "9" * 10000,
    "9e9999",
    "-9e9999",
    "1e10000",
    "-1e10000",
    "9" * 10000 + "e10000",
    // one bit past the rational bound: 1/10^10000, (10^10000 - 1)/10^10000
    "0." + "0" * 9999 + "1",
    "0." + "0" * 10000 + "1e1",
    "0." + "9" * 10000,
    "[" * 256 + "[]" + "]" * 256,
    // an empty container is refused at its bracket, so before what follows it is read
    "[" * 256 + "{}" + "]" * 256,
    "[" * 256 + "{}",
    // refusal order (canonical-encoding.md section 3): the first fault in reading order, but a member name's unpaired
    // surrogate is refused when its object closes, after its values and the check for a repeat
    "{\"\\ud800\":1,\"\\ud800\":2}",
    "{\"\\udc00\":01}",
    "{\"\\udc00\":1",
    "{\"\\udc00\":" + "[" * 300 + "]" * 300 + "}",
    "{\"\\udc00\":\"\\ud800\"}",
    "{\"a\":{\"\\udc00\":1},\"a\":2}",
    "{\"\\udc00\":1,\"a\":1,\"a\":2}",
    "{\"a\":1,\"\\u0061\":2}",
    "{\"\\ud83d\\ude00\":1,\"\ud83d\ude00\":2}",
    // a byte-order mark is not whitespace, nor are the other Unicode spaces and JSON's excluded controls
    "\ufeff1",
    "\ufeff{}",
    "\u00a01",
    "[1,\u00a02]",
    "\u000b1",
    "1\u000c",
    "[1,\u000b2]",
    "{\"a\"\u000c:1}",
    "[1,2",
    "{\"a\":1",
    "\"abc",
    "\"\\x\"",
    "\"\\u12\"",
    "-",
    "+1",
    "1 2",
    "{1:2}",
    "[1]x"
  ) ++ exponentBudget

  /**
   * The exponent budget (canonical-encoding.md section 3), 2^24: 1677 numbers of exponent 9999 and one of 8893 spend it
   * exactly. The number that passes it is InvalidNumber before it is converted, even one too wide, and nothing after it
   * is read; at it, the text goes on to its next fault. A text at the budget is ~7 MB of value, so no row accepts one.
   */
  def exponentBudget: List[String] = {
    val full = List.fill(1677)("8e9999") :+ "8e8893"
    List(
      List.fill(1678)("8e9999").mkString("[", ",", "]"),
      (full :+ "1e1").mkString("[", ",", "]"),
      full.mkString("[", ",", ",]"),
      (full :+ "9e9999").mkString("[", ",", "]"),
      List.fill(1678)("1e-9999").mkString("[", ",", "]"),
      List.fill(1678)("8e9999").mkString("[", ",", ",\"x")
    )
  }

  /** Values with no JSON form, given directly in the data model. */
  val modelInputs: List[(String, CanonicalValue)] = List(
    "bytes(empty)"    -> CanonicalValue.bytes(ByteVector.empty),
    "bytes(01020304)" -> CanonicalValue.bytes(hex"01020304"),
    "rational(1/3)" -> CanonicalValue
      .number(xyz.kd5ujc.numerics.Ratio.of(1, 3).fixture)
      .fixture,
    "rational(-2^70/3)" -> CanonicalValue
      .number(
        xyz.kd5ujc.numerics.Ratio.of(-(BigInt(1) << 70), 3).fixture
      )
      .fixture,
    "rational(1/2^64)" -> CanonicalValue
      .number(
        xyz.kd5ujc.numerics.Ratio.of(1, BigInt(1) << 64).fixture
      )
      .fixture,
    // the widest parts a rational has (CanonicalValue.MaxRationalBits), for either sign; the last pair
    // is consecutive Fibonacci numbers, coprime and Euclid's worst case for its width (the binary gcd that
    // the JVM and Rust run on parts this close in length takes its most steps on consecutive Jacobsthal
    // numbers, among many other pairs)
    s"rational((2^$RationalBits-1)/2)"                     -> rational(Edge - 1, 2),
    s"rational(-2^$RationalBits/3)"                        -> rational(-Edge, 3),
    s"rational(2/(2^$RationalBits-1))"                     -> rational(2, Edge - 1),
    s"rational(F(${fibonacci._3})/F(${fibonacci._3 - 1}))" -> rational(fibonacci._1, fibonacci._2),
    // the widest integers (CanonicalValue.MaxIntegerBits), for either sign: 4153 bytes of magnitude
    s"int(2^$IntegerBits-1)" -> CanonicalGens.int(IntEdge - 1),
    s"int(-2^$IntegerBits)"  -> CanonicalGens.int(-IntEdge)
  )

  // defs: modelInputs and jsonInputs are built before vals below them would be set
  private def IntegerBits: Int = CanonicalValue.MaxIntegerBits
  private def RationalBits: Int = CanonicalValue.MaxRationalBits

  /** `2^MaxIntegerBits`: one bit wider than an integer may be. */
  private def IntEdge: BigInt = BigInt(1) << IntegerBits

  private def rational(n: BigInt, d: BigInt): CanonicalValue =
    CanonicalValue
      .number(xyz.kd5ujc.numerics.Ratio.of(n, d).fixture)
      .fixture

  /** `2^MaxRationalBits`: one bit wider than a rational's part may be. */
  private lazy val Edge: BigInt = BigInt(1) << CanonicalValue.MaxRationalBits

  /** The consecutive Fibonacci numbers `(F(k + 1), F(k))` with `F(k + 1)` exactly `MaxRationalBits` wide, and `k + 1`. */
  private lazy val fibonacci: (BigInt, BigInt, Int) = {
    @scala.annotation.tailrec
    def go(a: BigInt, b: BigInt, k: Int): (BigInt, BigInt, Int) =
      if (b.bitLength >= CanonicalValue.MaxRationalBits) (b, a, k) else go(b, a + b, k + 1)
    go(BigInt(1), BigInt(1), 2)
  }

  /** Tag 30 around `[n, d]`, whatever `n` and `d` are. */
  private def rationalBytes(n: BigInt, d: BigInt): ByteVector =
    hex"d81e82" ++ CanonicalGens.integerBytes(n) ++ CanonicalGens.integerBytes(d)

  /**
   * Values with a CBOR form whose JSON form would break the bounds parsing enforces, so rendering refuses them: only
   * rationals, since every integer renders: a scale of 10,001, a significand of 10,001 digits within the scale (the
   * widest numerator over 2), and a denominator of the widest a rational has (5^14306, 33,218 bits) whose scale is past
   * the bound.
   */
  val renderRejections: List[CanonicalValue] = List(
    rational(1, BigInt(1) << 10001),
    rational(Edge - 1, 2),
    rational(1, BigInt(5).pow(14306))
  )

  /**
   * A limit case's value: `leaf`, then each template wrapped around it its number of times with the value so far shared
   * (BuiltValues), so a value past a ceiling is a few nodes in memory and a few bytes in the file.
   */
  final case class Shared(leaf: CanonicalValue, wraps: List[(CanonicalValue, Int)]) {
    def value: CanonicalValue = BuiltValues.build(BuiltValues.Built(leaf, wraps.map(BuiltValues.Wrap(_, _)))).fixture

    /** The leaf's canonical CBOR, as hex. */
    def leafHex: String = CanonicalGens.encoded(leaf).toHex

    /** Each wrap's template, as the hex of its canonical CBOR, and its number of times. */
    def wrapsHex: List[(String, Int)] = wraps.map { case (t, n) => CanonicalGens.encoded(t).toHex -> n }
  }

  object Shared {
    def of(v: CanonicalValue): Shared = Shared(v, Nil)

    /** 2^31 nulls in pairs of pairs, 31 deep: weight 2^32 - 1, past both ceilings, refused from its weight. */
    val pastCeiling: Shared = Shared(CanonicalValue.CNull, List(BuiltValues.Pair -> 31))
  }

  /** A limit past both ceilings (conformance.md §4), which every SDK applies as its ceiling. */
  val beyondCeiling: Long = 1L << 40

  /**
   * Budgeted calls (canonical-encoding.md §2, §3, §4): `Cbor.encodeWithin` ("cbor"), `CanonicalJson.renderWithin`
   * ("json") or `TaggedHash.valueWithin` ("contentHash") of a value within a limit, at the output's length and one byte
   * under it (and one over, for the content hash), refused from the weight or as measured; JSON's first fault in
   * writing order, a part past the limit or what JSON cannot write; and a limit past the ceiling, applied as the
   * ceiling, for a value within it and one past it.
   */
  val limitCases: List[(String, CanonicalLimitEncoding, Shared, List[Long])] = {
    def length(encoding: CanonicalLimitEncoding, v: CanonicalValue): Long = encoding match {
      case CanonicalLimitEncoding.Cbor | CanonicalLimitEncoding.ContentHash => CanonicalGens.encoded(v).size
      case CanonicalLimitEncoding.Json => CanonicalJson.render(v).map(_.getBytes(UTF_8).length.toLong).fixture
    }
    def at(encoding: CanonicalLimitEncoding, v: CanonicalValue): List[Long] = {
      val n = length(encoding, v)
      List(n, n - 1)
    }
    def around(encoding: CanonicalLimitEncoding, v: CanonicalValue): List[Long] = {
      val n = length(encoding, v)
      List(n - 1, n, n + 1)
    }
    import CanonicalLimitEncoding.{Cbor => C, ContentHash => H, Json => J}
    val abc = text("abc")
    val nested = parsed("""{"b":[1,0.5,true,null,"é"],"a":{"k":-18446744073709551617}}""")
    val escaped = text("a\"\\\n\u0001é😀")
    val withBytes = array(CanonicalValue.CInt(1), CanonicalValue.CBytes(hex"01"))
    val wide = CanonicalValue.CInt((1L << 32) - 1)
    val bytes = CanonicalValue.CBytes(hex"0102030405")
    val past = "a value past the ceiling, built with shared parts: TooLarge at the ceiling, from its weight"
    val within = "a value within a limit past the ceiling, which is applied as the ceiling"
    List(
      ("cbor: a text, its weight past one byte under its length", C, Shared.of(abc), at(C, abc)),
      ("cbor: 2^32 - 1, weight 1 in 5 bytes, measured past one byte under", C, Shared.of(wide), at(C, wide)),
      ("cbor: a nested value", C, Shared.of(nested), at(C, nested)),
      ("cbor: null within 0 bytes", C, Shared.of(CanonicalValue.CNull), List(0L)),
      ("cbor: bytes, within their length and one under", C, Shared.of(bytes), at(C, bytes)),
      ("json: a text, measured past one byte under its length", J, Shared.of(abc), at(J, abc)),
      ("json: an escaped text, longer than its weight", J, Shared.of(escaped), at(J, escaped)),
      ("json: a nested value, members in code-point order", J, Shared.of(nested), at(J, nested)),
      ("json: bytes after a part that fits: TooLarge within 4, NotJsonRepresentable within 5", J, Shared.of(withBytes), List(4L, 5L)),
      (
        "json: a non-terminating rational: TooLarge from its weight, else NotJsonRepresentable",
        J,
        Shared.of(rational(1, 3)),
        List(1L, 1000L)
      ),
      (s"cbor: $within", C, Shared.of(abc), List(beyondCeiling)),
      (s"cbor: $past", C, Shared.pastCeiling, List(beyondCeiling)),
      (s"json: $within", J, Shared.of(abc), List(beyondCeiling)),
      (s"json: $past", J, Shared.pastCeiling, List(beyondCeiling)),
      ("contentHash: a nested value, one byte under its encoding's length, at it and one over", H, Shared.of(nested), around(H, nested)),
      (s"contentHash: $within", H, Shared.of(abc), List(beyondCeiling)),
      (s"contentHash: $past", H, Shared.pastCeiling, List(beyondCeiling))
    )
  }

  /** A built value's leaf and steps, as a limit row writes them (canonical-built-wrap, merkle-built-wrap). */
  private def sharedFields(v: Shared): List[(String, VectorJson)] =
    ("value" -> str(v.leafHex)) :: Option
      .when(v.wraps.nonEmpty)("steps" -> arr(v.wrapsHex.map { case (t, n) => obj("template" -> str(t), "times" -> num(n)) }))
      .toList

  /**
   * A budgeted call's outcome: its output, or its whole refusal (cbor.encodeWithin's and the content hash's encode
   * error, json.renderWithin's render error).
   */
  private def limitCase(name: String, encoding: CanonicalLimitEncoding, v: Shared, maxBytes: Long): VectorJson = {
    val value = v.value
    val result: Either[List[(String, VectorJson)], String] = encoding match {
      case CanonicalLimitEncoding.Cbor        => Cbor.encodeWithin(value, maxBytes).bimap(e => List("encodeError" -> typed(e)), _.toHex)
      case CanonicalLimitEncoding.Json        => CanonicalJson.renderWithin(value, maxBytes).leftMap(e => List("renderError" -> typed(e)))
      case CanonicalLimitEncoding.ContentHash => sha256.valueWithin(value, maxBytes).bimap(e => List("encodeError" -> typed(e)), _.hex)
    }
    obj(
      (List("name" -> str(name), "encoding" -> str(encoding.wire)) ++ sharedFields(v) ++ List(
        "maxBytes" -> num(maxBytes),
        "outcome"  -> result.fold(fields => obj(fields*), _ => str("accepted"))
      ) ++ result.toOption.map(o => "output" -> str(o)).toList)*
    )
  }

  /**
   * A typed encoder's text-keyed map of integers in 0..0 (canonical-encoding.md section 2): its name, its entries in
   * the order a caller gives them, and its weight budget. The values are taken in the canonical order of the encoded
   * keys, whatever order the caller's map gives or keeps them in: of two refused values, the shorter key's, given in
   * either order; within one UTF-8 length, code-point order; a key's UTF-8 length, not its UTF-16 one; code-point
   * order, not UTF-16 order (a supplementary code point and one in U+E000..U+FFFF); a value refused and the budget
   * passed at another, at a value or at a key, either way round; and a map within its weight, and one under it.
   */
  val typedMapCases: List[(String, List[(String, Long)], Long)] = {
    val default = Codec.DefaultEncodingWeight
    List(
      ("two values refused: the shorter key's, though code-point order puts it last", List("aa" -> 1L, "z" -> 5L), default),
      ("two values refused, the shorter key given first: the shorter key's", List("z" -> 5L, "aa" -> 1L), default),
      ("two values refused under keys of one UTF-8 length: the first in code-point order", List("b" -> 1L, "a" -> 5L), default),
      ("a key's UTF-8 length, not its UTF-16 length: 3 bytes before 4", List("😀" -> 5L, "abc" -> 1L), default),
      ("code-point order, not UTF-16 order: U+E000 before U+10000", List("\ud800\udc00" -> 5L, "\ue000a" -> 1L), default),
      ("the budget passed at the shorter key's value, before the longer key's refused value", List("aa" -> 1L, "z" -> 0L), 1L),
      ("the budget passed at the shorter key, before the longer key's refused value", List("aa" -> 1L, "z" -> 0L), 3L),
      ("the longer key's refused value, once the shorter key fits", List("aa" -> 1L, "z" -> 0L), 4L),
      ("the shorter key's refused value, before the budget passed at the longer key", List("aa" -> 0L, "z" -> 5L), 3L),
      ("every value within it, at its weight: accepted, the keys in the encoded order", List("aa" -> 0L, "z" -> 0L), 8L),
      ("every value within it, one under its weight: the longer key passes the budget", List("aa" -> 0L, "z" -> 0L), 7L)
    )
  }

  /** A typed map row's outcome: its encoding, or the typed encoder's whole refusal, a CanonicalError or TooLarge. */
  private def typedMapCase(name: String, entries: List[(String, Long)], budget: Long): VectorJson =
    typedMapRow(
      name,
      "entries" -> arr(entries.map { case (k, v) => obj("key" -> str(k), "value" -> num(v)) }),
      budget,
      Codec.textMap(Codec.longIn(0L, 0L)).encodeWithin(CanonicalEntries.from(entries).fixture, budget)
    )

  /** An inner map's key: `text` written `times` times over. */
  final case class RepeatedText(text: String, times: Int) {
    def built: String = text * times
  }

  /**
   * A typed encoder's text map of text maps of any whose inner values are all null (canonical-encoding.md section 2):
   * its name, its outer keys each with its inner map's keys, in the order a caller gives them, and its weight budget.
   * "a" drops a null under a key of 2^24 - 12 bytes, which leaves the allowance 10, and "b" opens within a budget of 20
   * with 15 of it left, so "b" can hold 7 + 5 = 12 entries: 13 are refused by their count, the budget, as "b" opens, and
   * 12 by the allowance, at the third dropped key; two exhaust the allowance exactly, and are accepted.
   */
  val typedNullMapCases: List[(String, List[(String, List[RepeatedText])], Long)] = {
    val spent = "a" -> List(RepeatedText("k", Codec.DefaultEncodingWeight.toInt - 12))
    def keys(n: Int): List[RepeatedText] = List.tabulate(n)(i => RepeatedText(s"k${10 + i}", 1))
    List(
      (
        "a map past the entries its budget and allowance left can hold: refused by its count, the budget",
        List(spent, "b" -> keys(13)),
        20L
      ),
      (
        "a map within the entries its budget and allowance left can hold: the allowance passed at its third dropped key",
        List(spent, "b" -> keys(12)),
        20L
      ),
      ("nulls that spend the allowance exactly: accepted, each dropped", List(spent, "b" -> keys(2)), 20L)
    )
  }

  /** A typed null-maps row's outcome, as [[typedMapCase]]'s: its encoding, or the typed encoder's whole refusal. */
  private def typedNullMapsCase(name: String, maps: List[(String, List[RepeatedText])], budget: Long): VectorJson = {
    val built = maps.map {
      case (k, nulls) => k -> CanonicalEntries.from(nulls.map(_.built -> (CanonicalValue.CNull: CanonicalValue))).fixture
    }
    typedMapRow(
      name,
      "maps" -> arr(maps.map {
        case (k, nulls) =>
          obj("key" -> str(k), "nulls" -> arr(nulls.map(t => obj("text" -> str(t.text), "times" -> num(t.times.toLong)))))
      }),
      budget,
      Codec.textMap(Codec.textMap(Codec.any)).encodeWithin(CanonicalEntries.from(built).fixture, budget)
    )
  }

  private def typedMapRow(
    name:   String,
    input:  (String, VectorJson),
    budget: Long,
    result: Either[Codec.Refusal, CanonicalValue]
  ): VectorJson = {
    val outcome = result match {
      case Left(e: CanonicalError) => obj("error" -> typed(e))
      case Left(e: Cbor.TooLarge)  => obj("encodeError" -> typed(e))
      case Right(_)                => str("accepted")
    }
    obj(
      (List("name" -> str(name), input, "budget" -> num(budget), "outcome" -> outcome) ++
      result.toOption.map(v => "output" -> str(Cbor.encode(v).fixture.toHex)).toList)*
    )
  }

  private def text(s:      String): CanonicalValue = CanonicalValue.text(s).fixture
  private def parsed(json: String): CanonicalValue = CanonicalJson.parse(json).fixture
  private def array(vs:    CanonicalValue*): CanonicalValue = CanonicalValue.array(vs.toVector).fixture

  val cborRejections: List[ByteVector] = List(
    hex"1817",
    hex"780161",
    hex"9f01ff",
    hex"f93c00",
    hex"fb3ff0000000000000",
    hex"f7",
    hex"c11a514b67b0",
    hex"c24101",
    hex"c2490001000000000000000000",
    hex"d81e820101",
    hex"d81e820204",
    hex"a2616201616101",
    hex"a2616101616102",
    hex"a16161f6",
    hex"a10101",
    // a key that is a non-empty array, and one that is a non-empty map
    hex"a1810000",
    hex"a1a161610000",
    hex"63eda080",
    hex"62c0af",
    hex"0000",
    hex"1a0001",
    hex"9bffffffffffffffff",
    hex"bb00000000ffffffff",
    hex"9800",
    hex"190017",
    hex"1c",
    hex"5f4100ff",
    hex"e0",
    hex"f818",
    hex"c248ffffffffffffffff",
    hex"c34101",
    hex"c201",
    hex"d81e01",
    hex"d81e83010203",
    hex"d81e820100",
    hex"d81e82c24901000000000000000001",
    hex"6261",
    hex"a1",
    hex"a2616101",
    hex"f0",
    // a 24-byte key before a shorter one
    hex"a2781861616161616161616161616161616161616161616161616101616201",
    // 257 levels: 256 arrays around an empty array, and 257 arrays around 0
    ByteVector.fill(256)(0x81) ++ hex"80",
    ByteVector.fill(256)(0x81) ++ hex"a0",
    ByteVector.fill(257)(0x81) ++ hex"00",
    // a container's count is checked against the bytes left before the depth limit: truncated, not too deep
    ByteVector.fill(256)(0x81) ++ hex"9bffffffffffffffff",
    ByteVector.fill(256)(0x81) ++ hex"81",
    // a map key is read whole before it is checked as text: a key nested too deep is DepthExceeded, not Unsupported
    hex"a1" ++ ByteVector.fill(256)(0x81) ++ hex"80",
    // a rational part one bit wider than CanonicalValue.MaxRationalBits, for either sign and either part, is outside the data
    // model: refused before any gcd, so before lowest terms (the first), before the denominator's range (the fifth) and
    // before the denominator is read (the sixth)
    rationalBytes(Edge * 2, Edge + 2),
    rationalBytes(Edge, 3),
    rationalBytes(-Edge - 1, 2),
    rationalBytes(3, Edge),
    rationalBytes(1, -Edge * 2),
    hex"d81e82" ++ CanonicalGens.integerBytes(Edge) ++ hex"6161",
    rationalBytes(1, BigInt(5).pow(14400)),
    // a numerator whose bignum has a leading zero byte and 4154 bytes in all: its form is checked before its width, so
    // it is non-canonical, not too wide
    hex"d81e82c259103a00" ++ ByteVector.fill(4153)(0xff) ++ hex"03",
    // an integer one bit wider than CanonicalValue.MaxIntegerBits, for either sign: refused from its length (4153 bytes,
    // the first 0x08), before it is built; and one a byte wider still
    CanonicalGens.integerBytes(IntEdge),
    CanonicalGens.integerBytes(-IntEdge - 1),
    CanonicalGens.integerBytes(IntEdge * 255),
    // a bignum's form, and that it is present in full, are checked before its width: 4154 bytes with a leading zero is
    // non-canonical, and a 2^32 - 1-byte bignum with 4 bytes present is truncated
    hex"c259103a00" ++ ByteVector.fill(4153)(0xff),
    hex"c35affffffff" ++ ByteVector.fill(4)(0xff),
    // the wrapped item's head is read before its kind: a float is Unsupported, a truncated head UnexpectedEnd
    hex"c2f90000",
    hex"c279",
    // no indefinite length is read, whatever holds it: a map's and a text's head, one inside an array and inside a map's
    // value, and a break with nothing open
    hex"bf616101ff",
    hex"7f6161ff",
    hex"82019fff",
    hex"a161619f01ff",
    hex"ff",
    // nor on the major types that have no indefinite form (unsigned and negative integers, tags), nor alone
    hex"1f",
    hex"3f",
    hex"df",
    hex"9f",
    // a tag's wrapped head is read before its shape: a rational of an indefinite array, a bignum of indefinite bytes
    // whose chunks would join to 2^64, and a bignum of an indefinite array
    hex"d81e9f0102ff",
    hex"c25f41014800000000000000000000ff",
    hex"c29fff",
    // an unsupported tag is refused before what it wraps is read
    hex"c19fff",
    // an indefinite head at the depth limit is refused as itself, before the depth is checked
    ByteVector.fill(256)(0x81) ++ hex"9fff",
    // a break inside a definite array, indefinite bytes in an array, and an indefinite map as a key
    hex"81ff",
    hex"815f4100ff",
    hex"a1bfff01",
    // major type 7's additional information 28 is a float or simple head, not a reserved value
    hex"fc",
    // a rational part that is not an integer, at the part's offset: a text numerator, a simple value as the denominator,
    // and a rational as the numerator (a tag other than 2 and 3 is no integer, not an item read in turn)
    hex"d81e82616101",
    hex"d81e8201f5",
    hex"d81e82d81e82010302",
    // an empty bignum is a leading zero (canonical-encoding.md §2), not a value in range
    hex"c240",
    // a negative denominator, a zero numerator (0/2 is not in lowest terms: 0 is the integer 0), and a part whose head
    // is not in shortest form
    hex"d81e820120",
    hex"d81e820002",
    hex"d81e82180102"
  )

  private val tagMessages: List[ByteVector] = List(ByteVector.empty, ByteVector("abc".getBytes(UTF_8)), hex"00ff00ff")

  /** Longer than every block size (SHA-512 and BLAKE2b 128 bytes, SHA3-256 and Keccak-256 136). */
  private val digestMessages: List[ByteVector] =
    List(ByteVector.empty, ByteVector("abc".getBytes(UTF_8)), ByteVector((0 until 200).map(_.toByte)))

  private val digesters: List[(String, ByteVector => ByteVector)] = List(
    "SHA-256"     -> (Hasher[Sha256].digest(_).bytes),
    "SHA-512"     -> (Hasher[Sha512].digest(_).bytes),
    "SHA3-256"    -> (Hasher[Sha3_256].digest(_).bytes),
    "SHA3-512"    -> (Hasher[Sha3_512].digest(_).bytes),
    "BLAKE2b-256" -> (Hasher[Blake2b256].digest(_).bytes),
    "BLAKE2b-512" -> (Hasher[Blake2b512].digest(_).bytes),
    "Keccak-256"  -> (Hasher[Keccak256].digest(_).bytes)
  )

  /** Candidate domain tags; each is checked against the grammar of section 4. */
  val domainTags: List[String] = List(
    tagName,
    "dilf4s/mpt/leaf/v1",
    "a/v0",
    "x1/a.b_c-d/v12",
    "a/0/v99",
    "v1",
    "",
    "/v1",
    "a/v",
    "a/v1x",
    "a/V1",
    "Dilf4s/a/v1",
    "dilf4s//v1",
    "dilf4s/.a/v1",
    "dilf4s/a/v1/",
    "dilf4s/a b/v1",
    "dilf4s/a/v1\n",
    "dilf4s/é/v1"
  )

  /** Candidate hash function names: the seven of section 4, then near misses of each kind. */
  val algorithmNames: List[String] = Hasher.all.map(_.name).toList ++ List(
    "sha-256",
    "SHA256",
    "SHA-1",
    "SHA3-384",
    "Keccak256",
    "keccak-256",
    "BLAKE2b",
    "BLAKE2B-256",
    "",
    " SHA-256",
    "SHA-256 ",
    "SHA-256\u0000",
    "SHA‐256",
    "é"
  )

  private val sha256Hex = Hasher[Sha256].digest(ByteVector("abc".getBytes(UTF_8))).hex
  private val sha512Hex = Hasher[Sha512].digest(ByteVector("abc".getBytes(UTF_8))).hex
  private val blake2bHex = Hasher[Blake2b256].digest(ByteVector("abc".getBytes(UTF_8))).hex

  /**
   * Digest hex, by algorithm (section 4): an optional `0x` and exactly the width's ASCII hex digits, either case.
   * Refusals: the width's digits and one more are read before the length is (conformance.md section 8), so a non-ASCII
   * character is refused at the same offset in every language's string units.
   */
  val digestHex: List[(String, String)] = {
    val d = sha256Hex
    List(
      "SHA-256"     -> d,
      "SHA-256"     -> d.toUpperCase,
      "SHA-256"     -> ("0x" + d),
      "SHA-256"     -> ("0x" + d.toUpperCase),
      "SHA-512"     -> sha512Hex,
      "BLAKE2b-256" -> blake2bHex,
      "Keccak-256"  -> d,
      // the prefix is "0x" alone, read once, and counted in an offset
      "SHA-256" -> ("0X" + d),
      "SHA-256" -> ("0x0x" + d.drop(4)),
      "SHA-256" -> ("x" + d.drop(1)),
      // lengths: empty, short, odd (the missing digit's offset), long by one digit and by one byte, twice the width
      "SHA-256"     -> "",
      "SHA-256"     -> "0x",
      "SHA-256"     -> d.dropRight(2),
      "SHA-256"     -> d.dropRight(1),
      "SHA-256"     -> ("0x" + d.dropRight(1)),
      "SHA-256"     -> (d + "0"),
      "SHA-256"     -> (d + "00"),
      "SHA-256"     -> ("0x" + d + "0"),
      "SHA-256"     -> (d * 2),
      "SHA-512"     -> d,
      "BLAKE2b-256" -> sha512Hex,
      // characters that are not ASCII hex digits: letters past f, space, underscore, a fullwidth digit, non-ASCII
      // text whose UTF-8 is longer than the width while its UTF-16 is not, and a non-digit one past the width
      "SHA-256" -> ("zz" + d.drop(2)),
      "SHA-256" -> (d.take(10) + "g" + d.drop(11)),
      "SHA-256" -> (d.take(2) + " " + d.drop(3)),
      "SHA-256" -> (d.take(1) + "_" + d.drop(2)),
      "SHA-256" -> ("１" + d.drop(1)),
      "SHA-256" -> ("é" + d.drop(1)),
      "SHA-256" -> (d.take(62) + "é"),
      "SHA-256" -> ("é" * 33),
      "SHA-256" -> ("é" * 40),
      "SHA-256" -> ("😀" * 20),
      "SHA-256" -> (d + "é"),
      "SHA-256" -> (d + "g" + d),
      // the reach is one digit past the width, not the whole text: a non-digit past it is not read, so the text is
      // refused by its length; a non-digit within it, after a prefix, is refused at its offset counting the prefix
      "SHA-256" -> (d + "0g"),
      "SHA-256" -> (d + "000g"),
      "SHA-256" -> ("0x" + d + "0g"),
      "SHA-256" -> ("0x" + d + "g"),
      // a non-digit before an odd length is refused at its offset, in every string unit (ASCII)
      "SHA-256" -> (d.take(62) + "g")
    )
  }

  private def ascii(s: String): ByteVector = ByteVector(s.getBytes(UTF_8))
  private val quux256 = ascii("QUUX-V01-CS02-with-expander-SHA256-128")
  private val quux512 = ascii("QUUX-V01-CS02-with-expander-SHA512-256")
  private val expandTag = ascii("dilf4s/vectors/expand/v1")

  /**
   * `expand_message_xmd` (RFC 9380 section 5.3.1): (algorithm, message, DST, length). RFC 9380's own K.1 and K.3
   * cases, every algorithm, DSTs at and past 255 bytes, the longest output; refusals in their order.
   */
  val expansions: List[(String, ByteVector, ByteVector, Long)] = List(
    ("SHA-256", ByteVector.empty, quux256, 32L),
    ("SHA-256", ascii("abc"), quux256, 32L),
    ("SHA-256", ascii("abcdef0123456789"), quux256, 32L),
    ("SHA-256", ByteVector.empty, quux256, 128L),
    ("SHA-512", ByteVector.empty, quux512, 32L),
    ("SHA-512", ascii("abc"), quux512, 128L),
    ("SHA3-256", ascii("abc"), expandTag, 48L),
    ("SHA3-512", ascii("abc"), expandTag, 48L),
    ("Keccak-256", ascii("abc"), expandTag, 48L),
    ("BLAKE2b-256", ascii("abc"), expandTag, 48L),
    ("BLAKE2b-512", ascii("abc"), expandTag, 48L),
    ("SHA-256", ascii("abc"), ByteVector.fill(255)(0x41), 32L),
    ("SHA-256", ascii("abc"), ByteVector.fill(256)(0x41), 32L),
    ("SHA-512", ascii("abc"), ByteVector.fill(300)(0x42), 64L),
    ("SHA-256", ascii("abc"), ByteVector(1), 1L),
    ("SHA-256", ByteVector.empty, expandTag, 8160L),
    ("SHA-256", ByteVector.empty, expandTag, 8161L),
    ("SHA-256", ByteVector.empty, expandTag, 0L),
    ("SHA-512", ByteVector.empty, expandTag, 16321L),
    ("SHA3-512", ByteVector.empty, expandTag, 65536L),
    ("SHA-256", ByteVector.empty, ByteVector.fill(256)(0x41), 4294967296L),
    // lengths checked before any narrowing: 2^16 + 32 and 2^32 + 32 are 32 in 16 or 32 bits, which would be accepted
    ("SHA-256", ascii("abc"), expandTag, 65568L),
    ("SHA-256", ascii("abc"), expandTag, 4294967328L),
    ("SHA-256", ascii("abc"), ByteVector.empty, 32L),
    ("SHA-256", ascii("abc"), ByteVector.empty, 0L),
    ("SHA-512", ascii("abc"), ByteVector.empty, 99999L)
  )

  private def hashOutcome(r: Either[HashError, ?]): List[(String, VectorJson)] =
    "outcome" -> r.fold(e => str(e.kind.wire), _ => str("accepted")) :: (r match {
      case Left(HashError.InvalidHex(offset))              => List("offset" -> num(offset))
      case Left(HashError.InvalidExpansion(refusal, _, _)) => List("refusal" -> str(refusal.wire))
      case _                                               => Nil
    })

  private def fromHex[H](h: Hasher[H], text: String): Either[HashError, ByteVector] = Digest.fromHex[H](text)(using h).map(_.bytes)

  private def expand[H](h: Hasher[H], msg: ByteVector, dst: ByteVector, length: Long): Either[HashError, ByteVector] =
    ExpandMessage.xmd[H](msg, dst, math.min(length, Int.MaxValue.toLong).toInt)(using h)

  /** A native error as a vector row writes it: its wire view's canonical encoding, the whole error (conformance.md §2). */
  private def typed[N, W](e: N)(using p: WireProjection[N, W], c: Canonical[W]): VectorJson = {
    val encoded = c.canonical(p.wire(e)).fixture
    VectorJson.value(encoded).fold(other => unexpected(other, s"a typed error's encoding: $e"), identity)
  }

  /** A refusal row's field: the whole error. */
  private def refusal(e: CanonicalError): List[(String, VectorJson)] = List("error" -> typed(e))

  /**
   * A JSON refusal: the whole error, its offset (if it has one) after ASCII only, where the SDKs' units for a JSON offset
   * agree (conformance.md §3), or no row: the generator refuses an input a reader could count otherwise.
   */
  private def jsonRefusal(in: String, e: CanonicalError): List[(String, VectorJson)] = {
    val offset = e match {
      case CanonicalError.JsonSyntax(offset, _)       => Some(offset)
      case CanonicalError.InvalidNumber(_, offset, _) => offset
      case _                                          => None
    }
    offset
      .filterNot(o => in.take(o.toInt).forall(_ < '\u0080'))
      .fold(refusal(e))(o => unexpected(o, s"a JSON offset after non-ASCII text: $in"))
  }

  def build: VectorJson = obj(
    "spec"                 -> str("docs/specs/canonical-encoding.md"),
    "version"              -> num(3),
    "contentHashTag"       -> str(tagName),
    "contentHashAlgorithm" -> str("SHA-256"),
    "json" -> arr(jsonInputs.map { in =>
      CanonicalJson.parse(in) match {
        case Right(v) =>
          val bytes = xyz.kd5ujc.core.canonical.CanonicalGens.encoded(v)
          obj(
            "json"        -> str(in),
            "cbor"        -> str(bytes.toHex),
            "contentHash" -> str(sha256(bytes).hex),
            // every value JSON reads renders and reads back (canonical-encoding.md section 3)
            "render" -> str(CanonicalJson.render(v).fixtureAt(in))
          )
        case Left(e) => obj(("json" -> str(in)) :: jsonRefusal(in, e)*)
      }
    }),
    "model" -> arr(modelInputs.map {
      case (name, v) =>
        val bytes = xyz.kd5ujc.core.canonical.CanonicalGens.encoded(v)
        obj("value" -> str(name), "cbor" -> str(bytes.toHex), "contentHash" -> str(sha256(bytes).hex))
    }),
    "renderRejections" -> arr(renderRejections.map { v =>
      CanonicalJson.render(v) match {
        case Left(e @ CanonicalJson.RenderError.Canonical(_)) =>
          obj(
            "cbor"  -> str(xyz.kd5ujc.core.canonical.CanonicalGens.encoded(v).toHex),
            "error" -> typed[CanonicalJson.RenderError, RenderError](e)
          )
        case other => unexpected(other, "renderRejections")
      }
    }),
    "limits" -> arr(limitCases.flatMap { case (name, encoding, v, limits) => limits.map(limitCase(name, encoding, v, _)) }),
    "typedMaps" -> arr(
      typedMapCases.map { case (name, entries, budget) => typedMapCase(name, entries, budget) } ++
      typedNullMapCases.map { case (name, maps, budget) => typedNullMapsCase(name, maps, budget) }
    ),
    "cborRejections" -> arr(cborRejections.map { b =>
      Cbor.decode(b).fold(e => obj(("cbor" -> str(b.toHex)) :: refusal(e)*), v => unexpected(v, s"cborRejections ${b.toHex}"))
    }),
    "taggedHash" -> arr(for {
      m <- tagMessages
      (name, digest) <- List[(String, ByteVector => Digest[?])](
        "SHA-256"     -> TaggedHash[Sha256](tag).apply,
        "SHA-512"     -> TaggedHash[Sha512](tag).apply,
        "SHA3-256"    -> TaggedHash[Sha3_256](tag).apply,
        "SHA3-512"    -> TaggedHash[Sha3_512](tag).apply,
        "Keccak-256"  -> TaggedHash[Keccak256](tag).apply,
        "BLAKE2b-256" -> TaggedHash[Blake2b256](tag).apply,
        "BLAKE2b-512" -> TaggedHash[Blake2b512](tag).apply
      )
    } yield obj("algorithm" -> str(name), "tag" -> str(tagName), "message" -> str(m.toHex), "digest" -> str(digest(m).hex))),
    "digests" -> arr(for {
      m              <- digestMessages
      (name, digest) <- digesters
    } yield obj("algorithm" -> str(name), "message" -> str(m.toHex), "digest" -> str(digest(m).toHex))),
    "domainTags" -> arr(domainTags.map(t => obj(("tag" -> str(t)) :: hashOutcome(DomainTag(t))*))),
    "algorithms" -> arr(algorithmNames.map(n => obj(("name" -> str(n)) :: hashOutcome(Hasher.named(n))*))),
    "digestHex" -> arr(digestHex.map {
      case (name, text) =>
        obj(("algorithm" -> str(name)) :: ("hex" -> str(text)) :: hashOutcome(Hasher.named(name).flatMap(fromHex(_, text)))*)
    }),
    "expansions" -> arr(expansions.map {
      case (name, msg, dst, length) =>
        val r = Hasher.named(name).flatMap(expand(_, msg, dst, length))
        obj(
          List(
            "algorithm" -> str(name),
            "message"   -> str(msg.toHex),
            "dst"       -> str(dst.toHex),
            "length"    -> num(length)
          ) ++ hashOutcome(r) ++ r.toOption.map(o => "output" -> str(o.toHex)).toList*
        )
    })
  )

  def render: String = VectorJson.pretty(build) + "\n"
}

/** `tools/sbt "core/Test/runMain xyz.kd5ujc.core.vectors.CanonicalVectorGen"` regenerates the committed vectors. */
object CanonicalVectorGen extends IOApp {

  def run(args: List[String]): IO[ExitCode] =
    IO {
      Files.createDirectories(CanonicalVectors.path.getParent)
      Files.write(CanonicalVectors.path, CanonicalVectors.render.getBytes(UTF_8))
    }.as(ExitCode.Success)
}
