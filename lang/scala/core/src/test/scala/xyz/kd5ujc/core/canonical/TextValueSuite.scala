package xyz.kd5ujc.core.canonical

import java.nio.charset.StandardCharsets.UTF_8

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import scodec.bits.ByteVector
import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

/** Text built from text already checked (joined, sliced, hex) is the text [[CanonicalValue.text]] gives, weight included. */
object TextValueSuite extends SimpleIOSuite with Checkers {

  private def t(s:    String): CText = CanonicalValue.text(s).fixture
  private def utf8(s: String): Long = s.getBytes(UTF_8).length.toLong

  /** UTF-16 units, not code points: a lone surrogate of either kind can fall anywhere, or two can make a pair. */
  private val units: Gen[String] = {
    val unit = Gen.frequency(
      6 -> Gen.alphaNumChar,
      2 -> Gen.oneOf('é', '中', '\u0000', '\u007f', '\uffff'),
      1 -> Gen.oneOf('\ud800', '\udbff'),
      1 -> Gen.oneOf('\udc00', '\udfff')
    )
    Gen.choose(0, 12).flatMap(n => Gen.listOfN(n, unit).map(_.mkString))
  }

  test("text refuses exactly the text with an unpaired surrogate, and weighs 1 and the UTF-8 length of the rest") {
    forall(units) { s =>
      val wellFormed = UTF_8.newEncoder().canEncode(s)
      CanonicalValue.text(s) match {
        case Right(c) =>
          expect(wellFormed, s"accepted ${s.map(_.toInt.toHexString)}")
            .and(expect.same(s, c.value))
            .and(expect.same(1L + utf8(s), c.weight))
        case Left(e) =>
          expect(!wellFormed, s"refused ${s.map(_.toInt.toHexString)}").and(expect.same(CanonicalError.UnpairedSurrogate, e))
      }
    }
  }

  pureTest("text refuses a lone surrogate at either end or within, and a reversed pair; it weighs each width exactly") {
    val refused = List("\ud800", "\udc00", "a\ud800", "\udc00a", "a\ud800b", "\udc00\ud800", "\ud83d\ude00\ud83d")
    val accepted = List("" -> 1L, "a" -> 2L, "é" -> 3L, "中" -> 4L, "😀" -> 5L, "a😀b" -> 7L, "\uffff" -> 4L)
    expect
      .same(refused.map(_ => Left(CanonicalError.UnpairedSurrogate)), refused.map(CanonicalValue.text))
      .and(expect.same(accepted, accepted.map { case (s, _) => s -> t(s).weight }))
  }

  test("joinedText is its parts with the separator between each two, and weighs what text measures") {
    forall(Gen.zip(Gen.choose(0, 6).flatMap(Gen.listOfN(_, CanonicalGens.text)), CanonicalGens.text)) {
      case (parts, separator) =>
        val joined = CanonicalValue.joinedText(parts.toVector.map(t), t(separator))
        val expected = parts.mkString(separator)
        expect.same(t(expected), joined).and(expect.same(1L + utf8(expected), joined.weight))
    }
  }

  pureTest("joinedText of no parts is empty, of one part is that part, and an empty part or separator adds nothing") {
    def joined(parts: Vector[String], separator: String) = {
      val j = CanonicalValue.joinedText(parts.map(t), t(separator))
      (j.value, j.weight)
    }
    expect
      .same(("", 1L), joined(Vector.empty, ","))
      .and(expect.same(("é", 3L), joined(Vector("é"), "--")))
      .and(expect.same(("a€€😀", 12L), joined(Vector("a", "", "😀"), "€")))
      .and(expect.same(("abc", 4L), joined(Vector("ab", "c"), "")))
      .and(expect.same(("", 1L), joined(Vector("", "", ""), "")))
      .and(expect.same(("😀😀", 9L), joined(Vector("😀", "😀"), "")))
  }

  pureTest("Weight.times is exact below the bound and saturates at it, as Weight.add does") {
    val max = Weight.Max
    expect
      .same(
        List(0L, 0L, 0L, 6L, max - 1, max, max, max, max),
        List(
          Weight.times(0L, 5L),
          Weight.times(7L, 0L),
          Weight.times(7L, -1L),
          Weight.times(2L, 3L),
          Weight.times(max / 2, 2L),
          Weight.times(max / 2 + 1, 2L),
          Weight.times(max, 2L),
          Weight.times(2L, max),
          Weight.times(1L, max)
        )
      )
      .and(expect.same(List(max, max - 1, 5L), List(Weight.add(max - 1, 2L), Weight.add(max - 3, 2L), Weight.add(2L, 3L))))
  }

  test("slicedText is what text gives for the substring: a cut through a pair is refused, and the weight is exact") {
    val cuts = for {
      s     <- Gen.zip(CanonicalGens.text, CanonicalGens.text).map { case (a, b) => a + b }
      from  <- Gen.choose(0, s.length)
      until <- Gen.choose(from, s.length)
    } yield (s, from, until)
    forall(cuts) {
      case (s, from, until) =>
        val expected = CanonicalValue.text(s.substring(from, until))
        val sliced = CanonicalValue.slicedText(t(s), from, until)
        expect.same(expected, sliced).and(expect.same(expected.map(_.weight), sliced.map(_.weight)))
    }
  }

  pureTest("slicedText weighs a short cut of long text and a long cut of it exactly, and keeps a full cut as it is") {
    val pad = " " * 1000
    val padded = t(pad + "é😀" + pad)
    val wide = t("é" * 1000)
    val pair = t("a😀b")
    def sized(r: Either[CanonicalError, CText]) = r.map(c => (c.value, c.weight))
    expect
      .same(Right(("é😀", 7L)), sized(CanonicalValue.slicedText(padded, 1000, 1003)))
      .and(expect.same(Right(("é" * 998, 1997L)), sized(CanonicalValue.slicedText(wide, 1, 999))))
      .and(expect.same(Right((pad, 1001L)), sized(CanonicalValue.slicedText(padded, 1003, 2003))))
      .and(expect(CanonicalValue.slicedText(padded, 0, 2003).exists(_ eq padded), "a full cut is the text itself"))
      .and(expect.same(Right(("😀", 5L)), sized(CanonicalValue.slicedText(pair, 1, 3))))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), CanonicalValue.slicedText(pair, 2, 4)))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), CanonicalValue.slicedText(pair, 0, 2)))
      .and(expect.same(Right(("", 1L)), sized(CanonicalValue.slicedText(pair, 2, 2))))
      .and(expect.same(Right(("", 1L)), sized(CanonicalValue.slicedText(pair, 4, 4))))
  }

  test("hexText is 0x and two lowercase digits a byte, and weighs 3 and 2 a byte, however the bytes are held") {
    forall(Gen.listOf(Gen.choose(Byte.MinValue, Byte.MaxValue))) { bs =>
      val b = ByteVector(bs)
      val expected = t("0x" + b.toHex)
      val chunked = b.take(bs.size.toLong / 2) ++ b.drop(bs.size.toLong / 2)
      expect
        .same(expected, CanonicalValue.hexText(b))
        .and(expect.same(3L + 2L * bs.size, CanonicalValue.hexText(b).weight))
        .and(expect.same(expected, CanonicalValue.hexText(chunked)))
        .and(expect.same(expected.weight, CanonicalValue.hexText(chunked).weight))
    }
  }

  pureTest("hexText writes each of the 256 bytes as its two digits, and no bytes as 0x") {
    val every = ByteVector((0 to 255).map(_.toByte))
    val expected = "0x" + (0 to 255).map(i => f"$i%02x").mkString
    val written = CanonicalValue.hexText(every)
    expect
      .same((expected, 515L), (written.value, written.weight))
      .and(expect.same(("0x", 3L), (CanonicalValue.hexText(ByteVector.empty).value, CanonicalValue.hexText(ByteVector.empty).weight)))
      .and(expect.same("0x00ff7f80", CanonicalValue.hexText(ByteVector(0x00, 0xff, 0x7f, 0x80)).value))
  }
}
