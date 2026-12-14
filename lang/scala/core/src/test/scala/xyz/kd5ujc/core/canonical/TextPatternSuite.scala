package xyz.kd5ujc.core.canonical

import cats.syntax.all._

import org.scalacheck.Gen
import weaver.SimpleIOSuite
import weaver.scalacheck.{CheckConfig, Checkers}

/** Each profile pattern's validator accepts exactly the language of its source, as a regular expression would. */
object TextPatternSuite extends SimpleIOSuite with Checkers {

  override def checkConfig: CheckConfig = super.checkConfig.withMinimumSuccessful(5000)

  // the reference: each source as java.util.regex reads it, whole (`matches`), on short text only
  private val references = TextPattern.values.toList.map(p => p -> p.source.r.pattern)

  private def agrees(s: String) =
    references.foldMap { case (p, reference) => expect.same((p, s) -> reference.matcher(s).matches(), (p, s) -> p.matches(s)) }

  // every class the patterns name, their separators, and characters outside them: upper case, a line end, non-ASCII
  private val char = Gen.oneOf("0x19afgz/._-A\né\ud800".toVector)
  private val part = Gen.oneOf("", "a", "0", "00", "0x", "x0", "ab", "a0f", "10", "9z", ".a", "a.", "a-b_c.d", "-", "_x", "A", "a\n", "é")

  test("on text over the patterns' alphabets") {
    forall(Gen.choose(0, 16).flatMap(n => Gen.listOfN(n, char)).map(_.mkString))(agrees)
  }

  test("on '/'-joined parts, valid and nearly so") {
    forall(Gen.choose(1, 6).flatMap(n => Gen.listOfN(n, part)).map(_.mkString("/")))(agrees)
  }

  pureTest("on the edges") {
    List(
      "",
      "0",
      "00",
      "01",
      "10",
      "0x",
      "0x0",
      "0x00",
      "0X00",
      "ab",
      "AB",
      "abc",
      "a",
      "a/",
      "/a",
      "a//b",
      "a/b",
      "a/.b",
      "a.b/c-d_e",
      "a b",
      "é"
    )
      .foldMap(agrees)
  }

  pureTest("each pattern's source is its profile text") {
    expect.same(
      List("([0-9a-f]{2})*", "0x([0-9a-f]{2})*", "0|[1-9][0-9]*", "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*"),
      TextPattern.values.toList.map(_.source)
    )
  }
}
