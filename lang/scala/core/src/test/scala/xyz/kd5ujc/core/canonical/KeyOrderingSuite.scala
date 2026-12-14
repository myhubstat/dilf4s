package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import weaver.SimpleIOSuite
import weaver.scalacheck.{CheckConfig, Checkers}

/**
 * The encoder orders a map's keys without encoding them: by UTF-8 length, then by code point, which is the bytewise
 * order of the keys' encodings, the order the decoder requires (it refuses any other).
 */
object KeyOrderingSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = CheckConfig.default.withMinimumSuccessful(2000)

  private def txt(s: String): CanonicalValue = CanonicalValue.text(s).fixture

  /** Code points either side of every UTF-8 width boundary and of the surrogate range. */
  private val keyChar: Gen[String] =
    Gen.oneOf("a", "z", "\u007f", "\u0080", "é", "߿", "ࠀ", "퟿", "", "￿", "𐀀", "😀", "􏿿")

  private val key: Gen[String] = Gen.choose(0, 6).flatMap(n => Gen.listOfN(n, keyChar).map(_.mkString))

  test("UTF-8 length, then code points, is the bytewise order of the encoded keys") {
    forall(Gen.zip(key, key)) {
      case (a, b) =>
        val (ea, eb) = (CanonicalGens.encoded(txt(a)), CanonicalGens.encoded(txt(b)))
        val byLength = Utf16.utf8Length(a).compare(Utf16.utf8Length(b))
        val ours = if (byLength != 0) byLength else Cbor.codePointCompare(a, b)
        expect(ours.sign == Cbor.compareBytes(ea, eb).sign, s"${a.toList} vs ${b.toList}: $ours")
    }
  }

  test("a map of such keys is written in the bytewise order of its encoded keys: it decodes back") {
    forall(Gen.listOfN(30, key)) { keys =>
      val m = CanonicalValue
        .map(keys.zipWithIndex.map { case (k, i) => k -> CanonicalValue.CInt(i) }.toMap)
        .fixture
      expect.same(Right(m), Cbor.decode(CanonicalGens.encoded(m)))
    }
  }
}
