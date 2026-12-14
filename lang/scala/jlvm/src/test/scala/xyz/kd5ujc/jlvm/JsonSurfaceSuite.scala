package xyz.kd5ujc.jlvm

import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalJson, CanonicalValue}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.test.fixture

import org.scalacheck.Gen
import scodec.bits.{ByteVector, hex}
import weaver.SimpleIOSuite
import weaver.scalacheck.{CheckConfig, Checkers}

/** The JSON surface's conversions: stack-safe at the deepest value, and rendering without converting. */
object JsonSurfaceSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = super.checkConfig.withMinimumSuccessful(5000)

  private def get[A](e: Either[?, A]): A = e.fixture
  private def text(s:   String): CanonicalValue = get(CanonicalValue.text(s))
  private def arr(vs:   CanonicalValue*): CanonicalValue = get(CanonicalValue.array(vs.toVector))
  private def obj(kvs:  (String, CanonicalValue)*): CanonicalValue = get(CanonicalValue.map(kvs))

  /** `leaf` under `depth - 1` levels, alternating arrays and maps, each also holding a byte string and a hex text. */
  private def deep(leaf: CanonicalValue, bytes: CanonicalValue, depth: Int): CanonicalValue =
    (1 until depth).foldLeft(arr(leaf, bytes)) { (v, i) =>
      if (i % 2 == 0) arr(bytes, v) else obj("0xab" -> v, "x" -> bytes)
    }

  pureTest("fromCanonicalJson and toCanonicalJson convert every level of a value MaxDepth deep, and invert each other") {
    val asBytes = deep(CBytes(hex"0102"), CBytes(hex"ff"), CanonicalValue.MaxDepth)
    val asText = deep(text("0x0102"), text("0xff"), CanonicalValue.MaxDepth)
    expect
      .same(CanonicalValue.MaxDepth, asBytes.depth)
      .and(expect.same(asBytes, JsonSurface.fromCanonicalJson(asText)))
      .and(expect.same(Right(asText), JsonSurface.toCanonicalJson(asBytes)))
      .and(expect.same(asBytes.weight, JsonSurface.fromCanonicalJson(asText).weight))
  }

  pureTest("render writes bytes as 0x-hex text at every depth, and parse reads the text back as the value") {
    val asBytes = deep(CBytes(hex"0102"), CBytes(hex"ff"), CanonicalValue.MaxDepth)
    val rendered = JsonSurface.render(asBytes)
    expect
      .same(
        rendered,
        CanonicalJson.render(get(JsonSurface.toCanonicalJson(asBytes))).left.map(e => JlvmError.Malformed(MalformedReason.Render(e)))
      )
      .and(expect.same(Right(asBytes), rendered.flatMap(JsonSurface.parse)))
  }

  pureTest("text in 0x-hex form has no rendering at any depth; as a map key it is only text") {
    val hexText = deep(text("0x01"), CNull, CanonicalValue.MaxDepth)
    val keyed = obj("0x01" -> CInt(1))
    expect(JsonSurface.render(hexText).isLeft, "0x-hex text at the bottom")
      .and(expect.same(Right("""{"0x01":1}"""), JsonSurface.render(keyed)))
      .and(expect.same(keyed, JsonSurface.fromCanonicalJson(keyed)))
  }

  pureTest("toCanonicalJson refuses a value too heavy to render from its weight, before converting it") {
    val dag = (1 to 70).foldLeft(CInt(1): CanonicalValue)((v, _) => arr(v, v))
    expect(JsonSurface.toCanonicalJson(dag).isLeft, "a saturated weight")
  }

  pureTest("a byte string past the rendering limit is refused before its hex is built") {
    val big = CBytes(scodec.bits.ByteVector.fill(10)(1))
    expect
      .same(Left(CanonicalJson.RenderError.TooLarge(23)), CanonicalJson.renderSurfaceWithin(big, 23L))
      .and(expect.same(Right("\"0x" + "01" * 10 + "\""), CanonicalJson.renderSurfaceWithin(big, 24L)))
  }

  // the regular expression the `0x`-hex form was read by before `TextPattern.Hex0x`, the reference on short text only
  private val HexBytes = "0x((?:[0-9a-f]{2})*)".r

  private def byRegex(s: String): Option[ByteVector] =
    s match {
      case HexBytes(digits) => ByteVector.fromHex(digits)
      case _                => None
    }

  /** The bytes `s` denotes, its conversion, and `check`'s whole refusal of it as a value, each as the regex read them. */
  private def agrees(s: String) = {
    val t = text(s)
    val bytes = byRegex(s)
    expect
      .same(s -> bytes, s -> JsonSurface.hexBytes(s))
      .and(expect.same(s -> bytes.fold(t)(CBytes(_)), s -> JsonSurface.fromCanonicalJson(t)))
      .and(expect.same(s -> bytes.as(JlvmError.Malformed(MalformedReason.HexTextSurface)).toLeft(()), s -> JsonSurface.check(arr(t))))
  }

  // the form's classes, the prefix, the cases and characters outside it, and the parts it is built of
  private val char = Gen.oneOf("0x19afgX/A é\n".toVector)
  private val part = Gen.oneOf("", "0", "x", "0x", "0X", "00", "ab", "AB", "a", "abc", "fg", "0x0", " ", "é")

  test("the 0x-hex form is read as the regular expression it replaced read it: over its alphabet") {
    forall(Gen.choose(0, 12).flatMap(n => Gen.listOfN(n, char)).map(_.mkString))(agrees)
  }

  test("the 0x-hex form is read as the regular expression it replaced read it: over its parts") {
    forall(Gen.choose(0, 5).flatMap(n => Gen.listOfN(n, part)).map(_.mkString))(agrees)
  }

  pureTest("the 0x-hex form is read as the regular expression it replaced read it: on the edges") {
    List("", "0x", "0x0", "0x00", "0X00", "0xAB", "0xab", "0xabc", "0xabcd", "x00", "00", "0x0g", "0x\n", " 0x00", "0x00 ", "0x0x00")
      .foldMap(agrees)
  }
}
