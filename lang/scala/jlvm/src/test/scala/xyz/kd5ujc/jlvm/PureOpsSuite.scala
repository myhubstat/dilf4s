package xyz.kd5ujc.jlvm

import java.nio.charset.StandardCharsets.UTF_8

import cats.Show

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{CanonicalGens, CanonicalValue, ValueKind}
import xyz.kd5ujc.jlvm.JlvmError._
import xyz.kd5ujc.numerics.Ratio
import xyz.kd5ujc.test.{fixture, unexpected}

import org.scalacheck.Gen
import scodec.bits.{ByteVector, hex}
import weaver.SimpleIOSuite
import weaver.scalacheck.Checkers

object PureOpsSuite extends SimpleIOSuite with Checkers {

  private given Show[Op] = Show.show(_.wire)
  private given Show[CanonicalValue] = Show.fromToString

  private def run(op: Op, args: CanonicalValue*): Either[JlvmError, CanonicalValue] =
    PureOps(op, args.toVector, Kernels.Default).getOrElse(
      Left(JlvmError.Malformed(MalformedReason.UnsupportedOperation(op, OperationForm.Strict)))
    )

  private def t(s: String): CanonicalValue = CanonicalValue.text(s).fixture
  private def i(n: Long): CanonicalValue = CInt(n)
  private def q(n: Long, d: Long): CanonicalValue =
    CanonicalValue.number(Ratio.of(n, d).fixture).fixture
  private def a(vs:  CanonicalValue*): CanonicalValue = CanonicalValue.array(vs.toVector).fixture
  private def m(kvs: (String, CanonicalValue)*): CanonicalValue = CanonicalValue.map(kvs).fixture
  private def ok(v:  CanonicalValue): Either[JlvmError, CanonicalValue] = Right(v)

  private def isType(r: Either[JlvmError, CanonicalValue]): Boolean = r match {
    case Left(JlvmError.Type(_, _)) => true
    case _                          => false
  }

  private val number: Gen[CanonicalValue] =
    Gen.oneOf(
      CanonicalGens.bigInt.map(CanonicalGens.int),
      CanonicalGens.ratio.map(r => CanonicalValue.number(r).fixture)
    )

  private val evaluatorOwned: Set[Op] = {
    import Op.{Map => MapOp, None => NoneOp, Some => SomeOp, _}
    scala.collection.immutable.Set[Op](If, And, Or, Default, Let, MapOp, Filter, Reduce, All, SomeOp, NoneOp, Find, Missing, MissingSome)
  }

  // ---- totality: the property that rules out unaccounted effects

  private def isVerifier(op: Op): Boolean =
    op.wire.endsWith("_verify") || scala.collection.immutable
      .Set[Op](Op.Ed25519VerifyStrict, Op.Ecrecover, Op.Poseidon, Op.Bn254Add, Op.Bn254Mul, Op.Bn254Pairing)
      .contains(op)

  private def owned(op: Op): Boolean = evaluatorOwned(op) || isVerifier(op)

  test("every value op is total: any arguments give a value or a typed error, never an exception") {
    val args = Gen.choose(0, 3).flatMap(Gen.listOfN(_, CanonicalGens.value(2))).map(_.toVector)
    forall(Gen.zip(Gen.oneOf(Op.values.toSeq), args)) {
      case (op, vs) =>
        expect.same(owned(op), PureOps(op, vs, Kernels.Default).isEmpty)
    }
  }

  pureTest("the evaluator owns exactly the lazy, binding, callback, lookup and verification ops") {
    expect.same(Op.values.toSet.filter(owned), Op.values.toSet.filter(op => PureOps(op, Vector.empty, Kernels.Default).isEmpty))
  }

  // ---- equality and ordering

  test("== is structural, != is its negation, and both are symmetric") {
    forall(Gen.zip(CanonicalGens.value(2), CanonicalGens.value(2))) {
      case (x, y) =>
        val eq = run(Op.Eq, x, y)
        expect
          .same(ok(CBool(x == y)), eq)
          .and(expect.same(eq, run(Op.Eq, y, x)))
          .and(expect.same(eq, run(Op.StrictEq, x, y)))
          .and(expect.same(ok(CBool(x != y)), run(Op.Ne, x, y)))
    }
  }

  pureTest("strict equality: no coercion, but 2.0 and 2 are one number") {
    expect
      .same(ok(False), run(Op.Eq, t("1"), i(1)))
      .and(expect.same(ok(False), run(Op.Eq, CNull, False)))
      .and(expect.same(ok(False), run(Op.StrictNe, CNull, CNull)))
      .and(expect.same(ok(True), run(Op.Eq, q(4, 2), i(2))))
      .and(expect.same(ok(True), run(Op.Eq, a(i(1), t("x")), a(i(1), t("x")))))
  }

  test("numbers order exactly, and the three relations agree") {
    forall(Gen.zip(number, number)) {
      case (x, y) =>
        val c = Values.number(x).get.compare(Values.number(y).get)
        expect
          .same(ok(CBool(c < 0)), run(Op.Lt, x, y))
          .and(expect.same(ok(CBool(c <= 0)), run(Op.Le, x, y)))
          .and(expect.same(ok(CBool(c > 0)), run(Op.Gt, x, y)))
          .and(expect.same(ok(CBool(c >= 0)), run(Op.Ge, x, y)))
    }
  }

  test("text orders by code point, which is the order of its UTF-8 bytes (portable across languages)") {
    forall(Gen.zip(CanonicalGens.text, CanonicalGens.text)) {
      case (x, y) =>
        val bytes = ByteVector(x.getBytes(UTF_8)).toIndexedSeq.map(_ & 0xff)
        val other = ByteVector(y.getBytes(UTF_8)).toIndexedSeq.map(_ & 0xff)
        val byByte = bytes
          .zip(other)
          .collectFirst { case (p, r) if p != r => Integer.compare(p, r) }
          .getOrElse(Integer.compare(bytes.size, other.size))
        expect.same(ok(CBool(byByte < 0)), run(Op.Lt, t(x), t(y)))
    }
  }

  pureTest("between, and ordering across kinds is a type error") {
    expect
      .same(ok(True), run(Op.Lt, i(1), i(2), i(3)))
      .and(expect.same(ok(False), run(Op.Lt, i(1), i(3), i(3))))
      .and(expect.same(ok(True), run(Op.Le, i(1), i(3), i(3))))
      .and(expect(isType(run(Op.Lt, i(1), t("2"))), "number < text"))
      .and(expect(isType(run(Op.Gt, CNull, i(0))), "null > number"))
      .and(expect(run(Op.Gt, i(1), i(2), i(3)).isLeft, "> takes 2 arguments"))
  }

  // ---- arithmetic

  test("+ and * are exact, commutative and associative; - and / invert them") {
    forall(Gen.zip(number, number, number)) {
      case (x, y, z) =>
        val nonZero = y != CInt(0)
        expect
          .same(run(Op.Add, x, y), run(Op.Add, y, x))
          .and(expect.same(run(Op.Mul, x, y), run(Op.Mul, y, x)))
          .and(expect.same(run(Op.Add, x, y, z), run(Op.Add, x, y).flatMap(s => run(Op.Add, s, z))))
          .and(expect.same(ok(x), run(Op.Add, x, y).flatMap(s => run(Op.Sub, s, y))))
          .and(expect(!nonZero || run(Op.Div, x, y).flatMap(d => run(Op.Mul, d, y)) == ok(x), "(x / y) * y == x"))
    }
  }

  test("% truncates like the host languages: x = y * trunc(x / y) + r, |r| < |y|, r has x's sign") {
    forall(Gen.zip(CanonicalGens.bigInt, CanonicalGens.bigInt.suchThat(_ != 0))) {
      case (x, y) =>
        val r = run(Op.Mod, CanonicalGens.int(x), CanonicalGens.int(y))
        expect
          .same(ok(CanonicalGens.int(x - y * (x / y))), r)
          .and(expect.same(ok(CanonicalGens.int(x % y)), r))
    }
  }

  test("rounding: half-even within 1/2, floor <= x < floor + 1, ceil - 1 < x <= ceil") {
    forall(CanonicalGens.ratio) { r =>
      val v = CanonicalValue.number(r).fixture
      val half = Ratio.of(1, 2).fixture
      def n(x: Either[JlvmError, CanonicalValue]): Ratio = { val v = x.fixture; Values.number(v).getOrElse(unexpected(v, "a number")) }
      val (rd, fl, ce) = (n(run(Op.Round, v)), n(run(Op.Floor, v)), n(run(Op.Ceil, v)))
      expect((r - rd).abs <= half, s"round($r) = $rd")
        .and(expect(fl <= r && r < fl + Ratio.integer(1), s"floor($r) = $fl"))
        .and(expect(ce - Ratio.integer(1) < r && r <= ce, s"ceil($r) = $ce"))
    }
  }

  pureTest("rounding at the tie points, division by zero, and numbers only") {
    expect
      .same(ok(i(2)), run(Op.Round, q(5, 2)))
      .and(expect.same(ok(i(4)), run(Op.Round, q(7, 2))))
      .and(expect.same(ok(i(-2)), run(Op.Round, q(-5, 2))))
      .and(expect.same(ok(i(3)), run(Op.RoundHalfUp, q(5, 2))))
      .and(expect.same(ok(i(-3)), run(Op.RoundHalfUp, q(-5, 2))))
      .and(expect.same(ok(q(1, 3)), run(Op.Div, i(1), i(3))))
      .and(expect.same(Left(JlvmError.Arithmetic(Op.Div, ArithmeticReason.DivisionByZero)), run(Op.Div, i(1), i(0))))
      .and(expect.same(Left(JlvmError.Arithmetic(Op.Mod, ArithmeticReason.DivisionByZero)), run(Op.Mod, i(1), i(0))))
      .and(expect(isType(run(Op.Add, i(1), CNull)), "null arithmetic is a type error"))
      .and(expect(isType(run(Op.Add, i(1), t("2"))), "no numeric strings"))
      .and(expect.same(ok(i(0)), run(Op.Add)))
      .and(expect.same(ok(i(1)), run(Op.Mul)))
      .and(expect(run(Op.Min).isLeft, "min has no identity"))
      .and(expect.same(ok(i(-5)), run(Op.Sub, i(5))))
      .and(expect.same(ok(i(1)), run(Op.Min, i(3), i(1), i(2))))
      .and(expect.same(ok(q(3, 2)), run(Op.Max, i(1), q(3, 2))))
  }

  pureTest("pow: integer exponents in -999..999, sizes bounded before computing") {
    expect
      .same(ok(i(1024)), run(Op.Pow, i(2), i(10)))
      .and(expect.same(ok(q(1, 8)), run(Op.Pow, i(2), i(-3))))
      .and(expect.same(ok(q(9, 4)), run(Op.Pow, q(3, 2), i(2))))
      .and(expect.same(ok(i(1)), run(Op.Pow, i(0), i(0))))
      .and(expect(run(Op.Pow, i(2), i(1000)).isLeft, "exponent bound"))
      .and(expect(run(Op.Pow, i(2), q(1, 2)).isLeft, "fractional exponent"))
      .and(expect(run(Op.Pow, i(0), i(-1)).isLeft, "zero to a negative power"))
      .and(
        expect(
          run(Op.Pow, CanonicalGens.int(BigInt(2).pow(1000)), i(999)) match {
            case Left(JlvmError.Limit(_)) => true
            case _                        => false
          },
          "result size bound"
        )
      )
  }

  // ---- text

  pureTest("cat renders numbers exactly and refuses non-terminating ones; arrays concatenate") {
    expect
      .same(ok(t("a1-2.5true")), run(Op.Cat, t("a"), i(1), q(-5, 2), True))
      .and(expect.same(ok(t("ab")), run(Op.Cat, t("a"), CNull, t("b"))))
      .and(expect(run(Op.Cat, q(1, 3)).isLeft, "1/3 has no decimal form"))
      .and(expect.same(ok(a(i(1), i(2), i(3))), run(Op.Cat, a(i(1)), a(i(2), i(3)))))
      .and(expect(isType(run(Op.Cat, a(i(1)), t("x"))), "no mixing arrays and text"))
  }

  pureTest("cat and join check every piece's kind before writing any, then refuse the first piece with no decimal form") {
    def undecimal(op: Op, negative: Boolean, bits: Int, denominator: Int): Either[JlvmError, CanonicalValue] =
      Left(JlvmError.Arithmetic(op, ArithmeticReason.NonTerminatingDecimal(negative, bits, denominator)))
    def unrendered(op: Op, kind: ValueKind): Either[JlvmError, CanonicalValue] = Left(JlvmError.Type(op, TypeReason.TextRendering(kind)))
    val map = m("k" -> i(1))
    val bytes = CBytes(hex"01")
    expect
      .same(unrendered(Op.Cat, ValueKind.Map), run(Op.Cat, q(1, 3), t("a"), map))
      .and(expect.same(unrendered(Op.Cat, ValueKind.Bytes), run(Op.Cat, q(1, 3), bytes, map)))
      .and(expect.same(undecimal(Op.Cat, false, 1, 2), run(Op.Cat, t("a"), q(1, 3), q(-4, 7))))
      .and(expect.same(undecimal(Op.Cat, true, 3, 3), run(Op.Cat, i(2), q(-4, 7), q(1, 3))))
      .and(expect.same(unrendered(Op.Join, ValueKind.Map), run(Op.Join, a(q(1, 3), map), t(","))))
      .and(expect.same(undecimal(Op.Join, true, 3, 3), run(Op.Join, a(t("x"), q(-4, 7), q(1, 3)), t(","))))
      .and(expect.same(ok(t("1,-2.5,true,,x")), run(Op.Join, a(i(1), q(-5, 2), True, CNull, t("x")), t(","))))
      .and(expect.same(ok(t("")), run(Op.Join, a(), t(","))))
      .and(expect.same(ok(t("")), run(Op.Cat, CNull, CNull)))
  }

  test("cat and join make text that weighs what text measures, from text, numbers, booleans and nulls") {
    val piece = Gen.oneOf(
      CanonicalGens.text.map(t),
      Gen.long.map(i),
      CanonicalGens.bigInt.map(CanonicalGens.int),
      Gen.oneOf(True, False, CNull, q(-5, 2))
    )
    def rendered(v: CanonicalValue): String = v match {
      case CText(s) => s
      case CNull    => ""
      case CBool(b) => b.toString
      case CInt(n)  => n.toString
      case _        => "-2.5"
    }
    forall(Gen.zip(Gen.choose(1, 6).flatMap(Gen.listOfN(_, piece)), CanonicalGens.text)) {
      case (ps, separator) =>
        val catted = t(ps.map(rendered).mkString)
        val joined = t(ps.map(rendered).mkString(separator))
        val cat = run(Op.Cat, ps*)
        val join = run(Op.Join, a(ps*), t(separator))
        expect
          .same(ok(catted), cat)
          .and(expect.same(Right(catted.weight), cat.map(_.weight)))
          .and(expect.same(ok(joined), join))
          .and(expect.same(Right(joined.weight), join.map(_.weight)))
    }
  }

  test("split and join are inverse for a non-empty separator") {
    forall(Gen.zip(CanonicalGens.text, Gen.oneOf(Gen.oneOf(",", "ab", "😀", "\u0000"), CanonicalGens.text.map(_ + "x")))) {
      case (s, sep) =>
        expect.same(ok(t(s)), run(Op.Split, t(s), t(sep)).flatMap(parts => run(Op.Join, parts, t(sep))))
    }
  }

  pureTest("split keeps empty pieces; an empty separator is a domain error") {
    expect
      .same(ok(a(t(""), t("a"), t(""), t("b"), t(""))), run(Op.Split, t(",a,,b,"), t(",")))
      .and(expect.same(Left(JlvmError.Domain(Op.Split, DomainReason.EmptySeparator)), run(Op.Split, t("ab"), t(""))))
  }

  pureTest("length and substr count code points") {
    expect
      .same(ok(i(3)), run(Op.Length, t("a😀b")))
      .and(expect.same(ok(t("😀b")), run(Op.Substr, t("a😀b"), i(1))))
      .and(expect.same(ok(t("😀")), run(Op.Substr, t("a😀b"), i(1), i(1))))
      .and(expect.same(ok(t("log")), run(Op.Substr, t("jsonlogic"), i(4), i(-2))))
      .and(expect.same(ok(t("ic")), run(Op.Substr, t("jsonlogic"), i(-2))))
      .and(expect.same(ok(t("")), run(Op.Substr, t("abc"), i(10))))
      .and(expect.same(ok(i(2)), run(Op.Length, CBytes(hex"0102"))))
  }

  test("substr agrees with slicing the code points") {
    forall(Gen.zip(CanonicalGens.text, Gen.choose(-10, 10), Gen.choose(0, 10))) {
      case (s, from, len) =>
        val cps = Values.codePoints(s)
        val start = if (from < 0) math.max(0, cps.size + from) else math.min(from, cps.size)
        expect.same(ok(t(Values.fromCodePoints(cps.slice(start, start + len)))), run(Op.Substr, t(s), i(from.toLong), i(len.toLong)))
    }
  }

  test("code-point comparison, which never allocates, agrees with comparing the code points") {
    forall(Gen.zip(CanonicalGens.text, CanonicalGens.text)) {
      case (x, y) =>
        val (a, b) = (Values.codePoints(x), Values.codePoints(y))
        val reference = a.zip(b).collectFirst { case (p, q) if p != q => Integer.compare(p, q) }.getOrElse(Integer.compare(a.size, b.size))
        expect.same(reference.sign, Values.compareCodePoints(x, y).sign)
    }
  }

  /** The Unicode `White_Space` property, as PropList.txt lists it. */
  private val whiteSpace: Set[Int] =
    Set(0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000) ++ (0x2000 to 0x200a)

  pureTest("the White_Space test holds for exactly the listed code points, over every code point") {
    val mismatches = (0 to Character.MAX_CODE_POINT).filter(c => Values.isWhiteSpace(c) != whiteSpace(c)).toList
    expect.same(List.empty[Int], mismatches).and(expect.same(25, (0 to Character.MAX_CODE_POINT).count(Values.isWhiteSpace)))
  }

  pureTest("the White_Space unit test agrees with the code-point test on every UTF-16 unit; no negative is white space") {
    val units = (0 to 0xffff).map(_.toChar)
    val mismatches = units.filter(c => Values.isWhiteSpaceUnit(c) != whiteSpace(c.toInt)).map(_.toInt).toList
    expect
      .same(List.empty[Int], mismatches)
      .and(expect.same(25, units.count(Values.isWhiteSpaceUnit)))
      .and(expect.same(List(false, false, false, false), List(-1, Int.MinValue, 0x10000 + 0x20, Int.MaxValue).map(Values.isWhiteSpace)))
  }

  test("trim, scanning from both ends, agrees with dropping White_Space code points") {
    val piece = Gen.oneOf(
      Gen.oneOf(whiteSpace.toList).map(c => new String(Character.toChars(c))),
      Gen.oneOf("a", "😀", "\uffff", "é", "\ufeff", "\u180e", "\u200b", "\ud83d", "\ude00", "\u0000")
    )
    forall(Gen.choose(0, 8).flatMap(n => Gen.listOfN(n, piece).map(_.mkString))) { s =>
      val reference = Values.fromCodePoints(Values.codePoints(s).dropWhile(whiteSpace).reverse.dropWhile(whiteSpace).reverse)
      expect.same(reference, Values.trim(s))
    }
  }

  pureTest("trim strips every White_Space code point at either end, and nothing else") {
    val each = whiteSpace.toList.sorted.map { c =>
      val w = new String(Character.toChars(c))
      expect.same("x", Values.trim(w + "x" + w)).and(expect.same(s"a${w}😀${w}b", Values.trim(w * 3 + s"a${w}😀${w}b" + w * 2)))
    }
    val all = whiteSpace.toList.sorted.map(c => new String(Character.toChars(c))).mkString
    each
      .reduce(_ and _)
      .and(expect.same("", Values.trim(all)))
      .and(expect.same("", Values.trim(all.reverse * 1000)))
      .and(expect.same("", Values.trim("")))
      .and(expect.same("😀", Values.trim(" 😀\u3000")))
      .and(expect.same("😀 😀", Values.trim("\u2000😀 😀\u2000")))
      .and(expect.same("\ud83d", Values.trim(" \ud83d ")))
      .and(expect.same("\ude00", Values.trim("\u00a0\ude00\u0085")))
      .and(expect.same("\ufeff\u180e\u200b", Values.trim(" \ufeff\u180e\u200b ")))
      .and(expect.same("x", Values.trim(" " * 64000 + "x" + "\t" * 64000)))
  }

  pureTest("trim is exact with padding and text on either side of every scan stride boundary") {
    val stride = Values.ScanStride
    val lengths = List(0, 1, stride - 1, stride, stride + 1, 2 * stride - 1, 2 * stride, 2 * stride + 1, 5 * stride)
    val cases = for {
      left  <- lengths
      body  <- List("", "x", "x y", "\ud83d\ude00")
      right <- lengths
    } yield (left, body, right)
    val wrong = cases.filter {
      case (left, body, right) =>
        val s = " " * left + body + "\u3000" * right
        val expected = if (body.isEmpty) (s.length, s.length) else (left, left + body.length)
        Values.trimmedRange(s) != expected || run(Op.Trim, t(s)) != ok(t(body))
    }
    // the lengths are distinct only for a stride of at least 2: each boundary is then on both sides of the padding
    expect
      .same(List.empty[(Int, String, Int)], wrong)
      .and(expect.same(9, lengths.distinct.size))
      .and(expect.same(256, stride))
      .and(expect.same(324, cases.size))
  }

  test("trim's text weighs what text measures, whether it keeps more or less than it drops") {
    val space = Gen.oneOf(whiteSpace.toList).map(c => new String(Character.toChars(c)))
    val padded = for {
      left  <- Gen.choose(0, 6).flatMap(Gen.listOfN(_, space))
      body  <- CanonicalGens.text
      right <- Gen.choose(0, 6).flatMap(Gen.listOfN(_, space))
    } yield left.mkString + body + right.mkString
    forall(padded) { s =>
      val expected = t(Values.trim(s))
      val trimmed = run(Op.Trim, t(s))
      expect.same(ok(expected), trimmed).and(expect.same(Right(expected.weight), trimmed.map(_.weight)))
    }
  }

  pureTest("trim of long padding around a short text, and of a long text in short padding, weighs each exactly") {
    def sized(r: Either[JlvmError, CanonicalValue]) = r.map(v => (v, v.weight))
    expect
      .same(Right((t("é"), 3L)), sized(run(Op.Trim, t(" " * 32000 + "é" + "\u3000" * 100))))
      .and(expect.same(Right((t("😀" * 1000), 4001L)), sized(run(Op.Trim, t("\t" + "😀" * 1000 + " ")))))
      .and(expect.same(Right((t("x"), 2L)), sized(run(Op.Trim, t("x")))))
      .and(expect.same(Right((t(""), 1L)), sized(run(Op.Trim, t(" \u00a0\u2028 ")))))
      .and(expect.same(Right((t(""), 1L)), sized(run(Op.Trim, t("")))))
      .and(expect.same(Right((t("a \u3000 b"), 8L)), sized(run(Op.Trim, t("\u0085a \u3000 b\u00a0")))))
  }

  test("substring search is linear-time KMP and agrees with String.indexOf") {
    val alphabet = Gen.oneOf("a", "b", "😀")
    val str = Gen.choose(0, 12).flatMap(Gen.listOfN(_, alphabet)).map(_.mkString)
    forall(Gen.zip(str, str, Gen.choose(0, 12))) {
      case (h, n, from) =>
        val start = math.min(from, h.length)
        expect.same(h.indexOf(n, start), Values.indexOf(h, n, start))
    }
  }

  pureTest("substr and slice clamp lengths and indices beyond 64 bits") {
    val huge = CanonicalGens.int(BigInt(10).pow(30))
    expect
      .same(ok(t("bc")), run(Op.Substr, t("abc"), i(1), huge))
      .and(expect.same(ok(t("abc")), run(Op.Substr, t("abc"), CanonicalGens.int(-huge.value))))
      .and(expect.same(ok(a(i(2))), run(Op.Slice, a(i(1), i(2)), i(1), huge)))
  }

  pureTest("numbers stay within MaxNumberBits, checked on operands and results") {
    val big = CanonicalGens.int(BigInt(2).pow(Values.MaxNumberBits - 1))
    def limited(r: Either[JlvmError, CanonicalValue]) = r match {
      case Left(JlvmError.Limit(_)) => true
      case _                        => false
    }
    val half = CanonicalGens.int(BigInt(2).pow(Values.MaxNumberBits - 2))
    expect
      .same(ok(big), run(Op.Add, half, half))
      .and(expect(limited(run(Op.Add, big, big)), "2^4096 has 4097 bits"))
      .and(expect(limited(run(Op.Mul, big, big)), "product too wide"))
      .and(expect(limited(run(Op.Add, CanonicalGens.int(BigInt(2).pow(5000)), i(1))), "operand too wide"))
      .and(expect(limited(run(Op.Lt, CanonicalGens.int(BigInt(2).pow(5000)), i(1))), "ordering reads the bound too"))
      .and(expect(limited(run(Op.BytesToInt, CBytes(ByteVector.fill(600)(1)))), "bytes_to_int bound"))
      .and(expect.same(ok(i(1)), run(Op.BytesToInt, CBytes(ByteVector.fill(600)(0) :+ 1.toByte))))
  }

  pureTest("results stay within MaxWeight: doubling text with cat hits a limit, not memory") {
    val start = t("x" * 4096)
    val doubled = (1 to 16).foldLeft[Either[JlvmError, CanonicalValue]](ok(start))((acc, _) => acc.flatMap(v => run(Op.Cat, v, v)))
    expect(
      doubled match {
        case Left(JlvmError.Limit(_)) => true
        case _                        => false
      },
      "doubling 4 KiB sixteen times exceeds 16 Mi weight"
    )
  }

  pureTest("case mapping is ASCII only: other letters, Unicode case and context are left alone; trim strips Unicode white space") {
    expect
      .same(ok(t("hello, world 1")), run(Op.Lower, t("HeLLo, WORLD 1")))
      .and(expect.same(ok(t("STRAßE")), run(Op.Upper, t("straße"))))
      .and(expect.same(ok(t("i \u0130 \u0131 i")), run(Op.Lower, t("I \u0130 \u0131 i"))))
      .and(expect.same(ok(t("\u039f\u03a3 \u03a3\u039f")), run(Op.Lower, t("\u039f\u03a3 \u03a3\u039f"))))
      .and(expect.same(ok(t("\u00c9 E\u0301")), run(Op.Upper, t("\u00c9 e\u0301"))))
      .and(expect.same(ok(t("\ud803\udd50")), run(Op.Lower, t("\ud803\udd50"))))
      .and(expect.same(ok(t("x")), run(Op.Trim, t(" x "))))
      .and(expect.same(ok(t("x\ufeff")), run(Op.Trim, t("\u0085x\ufeff"))))
      .and(expect(isType(run(Op.Upper, i(1))), "text only"))
  }

  pureTest("startsWith and endsWith: null means absent") {
    expect
      .same(ok(True), run(Op.StartsWith, t("abc"), t("ab")))
      .and(expect.same(ok(True), run(Op.EndsWith, t("abc"), t("bc"))))
      .and(expect.same(ok(False), run(Op.StartsWith, CNull, t("a"))))
      .and(expect.same(ok(False), run(Op.EndsWith, t("a"), CNull)))
      .and(expect(isType(run(Op.StartsWith, i(1), t("1"))), "no coercion"))
  }

  // ---- collections

  test("reverse is an involution, unique is idempotent, length of a cat is the sum") {
    forall(Gen.zip(CanonicalGens.value(1), CanonicalGens.value(1)).map { case (x, y) => (a(x, y, x), a(y)) }) {
      case (xs, ys) =>
        expect
          .same(ok(xs), run(Op.Reverse, xs).flatMap(run(Op.Reverse, _)))
          .and(expect.same(run(Op.Unique, xs), run(Op.Unique, xs).flatMap(run(Op.Unique, _))))
          .and(expect.same(ok(i(4)), run(Op.Cat, xs, ys).flatMap(run(Op.Length, _))))
    }
  }

  pureTest("in, intersect, merge, slice, flatten, count") {
    expect
      .same(ok(True), run(Op.In, t("b"), t("abc")))
      .and(expect.same(ok(True), run(Op.In, i(2), a(i(1), i(2)))))
      .and(expect.same(ok(False), run(Op.In, CNull, a(CNull))))
      .and(expect.same(ok(True), run(Op.In, CBytes(hex"02"), CBytes(hex"010203"))))
      .and(expect(isType(run(Op.In, i(1), t("123"))), "no coercion of the needle"))
      .and(expect.same(ok(True), run(Op.Intersect, a(i(1)), a(i(2), i(1)))))
      .and(expect.same(ok(True), run(Op.Intersect, CNull, a())))
      .and(expect.same(ok(False), run(Op.Intersect, a(i(1)), CNull)))
      .and(expect.same(ok(a(i(1), i(2), i(3), a(i(4)))), run(Op.Merge, a(i(1)), i(2), a(i(3), a(i(4))))))
      .and(expect.same(ok(m("a" -> i(1), "b" -> i(3))), run(Op.Merge, m("a" -> i(1), "b" -> i(2)), m("b" -> i(3)))))
      .and(expect.same(ok(a(i(2), i(3))), run(Op.Slice, a(i(1), i(2), i(3), i(4)), i(1), i(-1))))
      .and(expect.same(ok(a(i(1), i(2), a(i(3)))), run(Op.Flatten, a(a(i(1), i(2)), a(a(i(3)))))))
      .and(expect.same(ok(i(3)), run(Op.Count, a(i(1), CNull, False))))
  }

  pureTest("in finds an array or a map only where an element equals it, whatever near-equal elements come first") {
    val needle = a(i(1), a(i(2)))
    // equal to the needle but in one place each, or of another kind
    val nearArrays =
      List(a(i(1), a(i(3))), a(i(1), a(i(2), CNull)), a(a(i(1), a(i(2)))), a(i(1)), a(i(1), a(t("2"))), m("0" -> i(1), "1" -> a(i(2))))
    val keyed = m("a" -> i(1), "b" -> a(t("x")))
    val nearMaps = List(
      m("a" -> i(1), "b" -> a(t("y"))),
      m("a" -> i(1)),
      m("a" -> i(1), "b" -> t("x")),
      m("a" -> i(1), "B" -> a(t("x"))),
      m("a" -> i(1), "b" -> a(t("x")), "c" -> i(2)),
      a(t("a"), i(1), t("b"), a(t("x")))
    )
    // past the 32 elements compared by index
    val long = a((0 until 40).map(n => i(n.toLong))*)
    val nearLong = a((0 until 40).map(n => i(if (n == 39) -1L else n.toLong))*)
    expect
      .same(ok(False), run(Op.In, needle, a(nearArrays*)))
      .and(expect.same(ok(True), run(Op.In, needle, a((nearArrays :+ a(i(1), a(i(2))))*))))
      // 4/2 is the integer 2
      .and(expect.same(ok(True), run(Op.In, needle, a(i(3), a(i(1), a(q(4, 2)))))))
      .and(expect.same(ok(False), run(Op.In, keyed, a(nearMaps*))))
      .and(expect.same(ok(True), run(Op.In, keyed, a((nearMaps :+ m("b" -> a(t("x")), "a" -> i(1)))*))))
      // a null value is no entry
      .and(expect.same(ok(True), run(Op.In, keyed, a(m("a" -> i(1), "b" -> a(t("x")), "c" -> CNull)))))
      .and(expect.same(ok(False), run(Op.In, long, a(nearLong, a()))))
      .and(expect.same(ok(True), run(Op.In, long, a(nearLong, a((0 until 40).map(n => i(n.toLong))*)))))
      .and(expect.same(ok(False), run(Op.In, a(), a(m(), CNull))))
      .and(expect.same(ok(True), run(Op.In, m(), a(a(), m()))))
      .and(expect(isType(run(Op.In, needle, t("[1,[2]]"))), "an array is not looked for in text"))
  }

  // ---- objects

  pureTest("keys, values and entries in code-point order; null is absent") {
    val o = m("b" -> i(2), "a" -> i(1), "é" -> i(3), "Z" -> i(0))
    expect
      .same(ok(a(t("Z"), t("a"), t("b"), t("é"))), run(Op.Keys, o))
      .and(expect.same(ok(a(i(0), i(1), i(2), i(3))), run(Op.Values, o)))
      .and(expect.same(ok(a(a(t("a"), i(1)))), run(Op.Entries, m("a" -> i(1)))))
      .and(expect.same(ok(CNull), run(Op.Keys, CNull)))
  }

  test("set then get reads back; set to null and unset both remove; has agrees with get") {
    forall(Gen.zip(CanonicalGens.value(2), CanonicalGens.text, CanonicalGens.value(1))) {
      case (base, key, v) =>
        val o = base match {
          case CMap(_) => base
          case other   => m("x" -> other)
        }
        val k = t(key)
        val removed = run(Op.Unset, o, k)
        expect
          .same(ok(v), run(Op.Set, o, k, v).flatMap(run(Op.Get, _, k)))
          .and(expect.same(removed, run(Op.Set, o, k, CNull)))
          .and(expect.same(ok(False), removed.flatMap(run(Op.Has, _, k))))
          .and(expect.same(ok(i(7)), removed.flatMap(run(Op.Get, _, k, i(7)))))
    }
  }

  // ---- bytes and hashing

  test("hex and unhex are inverse; int_to_bytes and bytes_to_int are inverse") {
    forall(Gen.zip(Gen.listOf(Gen.choose(Byte.MinValue, Byte.MaxValue)), CanonicalGens.bigInt.map(_.abs))) {
      case (bs, n) =>
        val b = CBytes(ByteVector(bs))
        expect
          .same(ok(b), run(Op.Hex, b).flatMap(run(Op.Unhex, _)))
          .and(expect.same(ok(CanonicalGens.int(n)), run(Op.IntToBytes, CanonicalGens.int(n)).flatMap(run(Op.BytesToInt, _))))
          .and(expect.same(ok(CanonicalGens.int(n)), run(Op.IntToBytes, CanonicalGens.int(n), i(40)).flatMap(run(Op.BytesToInt, _))))
    }
  }

  pureTest("hex is refused for its weight, 3 and 2 a byte: written exactly at the bound, refused one byte past it") {
    val most = (Values.MaxWeight - 3) / 2
    val written = run(Op.Hex, CBytes(ByteVector.fill(most)(0xab)))
    expect
      .same(Right(Values.MaxWeight - 1), written.map(_.weight))
      .and(
        expect.same(
          Right((2L + 2L * most, "0xabab", "abab")),
          written.map {
            case CText(s) => (s.length.toLong, s.take(6), s.takeRight(4))
            case other    => (0L, other.toString, "")
          }
        )
      )
      .and(
        expect.same(
          Left(JlvmError.Limit(LimitReason.ValueWeight(Construct.Operation(Op.Hex), Values.MaxWeight))),
          run(Op.Hex, CBytes(ByteVector.fill(most + 1)(0)))
        )
      )
      .and(expect.same(ok(t("0x")), run(Op.Hex, CBytes(ByteVector.empty))))
      .and(expect.same(ok(t("0x00ff7f80")), run(Op.Hex, CBytes(hex"00ff7f80"))))
  }

  pureTest("hex_to_int takes bytes (the 0x surface) or 0x text; int_to_bytes widths") {
    expect
      .same(ok(i(255)), run(Op.HexToInt, CBytes(hex"ff")))
      .and(expect.same(ok(i(4096)), run(Op.HexToInt, t("0x1000"))))
      .and(expect(run(Op.HexToInt, t("0xFF")).isLeft, "lowercase only, as in metakit"))
      .and(expect(run(Op.HexToInt, t("ff")).isLeft, "0x prefix required"))
      .and(expect.same(ok(CBytes(hex"0001")), run(Op.IntToBytes, i(1), i(2))))
      .and(expect.same(ok(CBytes(ByteVector.empty)), run(Op.IntToBytes, i(0))))
      .and(expect(run(Op.IntToBytes, i(256), i(1)).isLeft, "does not fit"))
      .and(expect(run(Op.IntToBytes, i(-1)).isLeft, "unsigned"))
  }

  pureTest("< and <= of three and int_to_bytes refuse in argument order before their work (#298)") {
    // both pairs' kinds and widths before either comparison; the integer's kind and sign, the width's kind and range,
    // then the fit from the bit length, before the integer is converted
    val wide = CanonicalGens.int(BigInt(2).pow(4096))
    def ordering(op:   Op, l: ValueKind, r: ValueKind) = Left(JlvmError.Type(op, TypeReason.Ordering(l, r)))
    def tooWide(op:    Op) = Left(JlvmError.Limit(LimitReason.NumberBits(op, 4096)))
    def domain(reason: DomainReason) = Left(JlvmError.Domain(Op.IntToBytes, reason))
    expect
      .same(ordering(Op.Lt, ValueKind.Text, ValueKind.Int), run(Op.Lt, t("a"), i(1), m()))
      .and(expect.same(tooWide(Op.Lt), run(Op.Lt, wide, i(1), t("a"))))
      .and(expect.same(ordering(Op.Lt, ValueKind.Int, ValueKind.Text), run(Op.Lt, i(1), i(2), t("a"))))
      .and(expect.same(tooWide(Op.Le), run(Op.Le, i(1), i(2), wide)))
      .and(expect.same(ordering(Op.Le, ValueKind.Text, ValueKind.Int), run(Op.Le, t("b"), t("a"), i(1))))
      .and(expect.same(domain(DomainReason.NegativeInteger), run(Op.IntToBytes, i(-1), t("w"))))
      .and(
        expect.same(
          Left(JlvmError.Type(Op.IntToBytes, TypeReason.Expected(Vector(ValueKind.Int), ValueKind.Text))),
          run(Op.IntToBytes, i(256), t("w"))
        )
      )
      .and(expect.same(tooWide(Op.IntToBytes), run(Op.IntToBytes, wide, i(2000))))
      .and(expect.same(domain(DomainReason.IntegerWidth(1024)), run(Op.IntToBytes, i(256), i(2000))))
      .and(expect.same(domain(DomainReason.IntegerDoesNotFit(1)), run(Op.IntToBytes, i(256), i(1))))
      .and(expect.same(domain(DomainReason.IntegerDoesNotFit(2)), run(Op.IntToBytes, i(65536), i(2))))
      .and(expect.same(ok(CBytes(ByteVector.empty)), run(Op.IntToBytes, i(0), i(0))))
      .and(expect.same(ok(CBytes(hex"0000")), run(Op.IntToBytes, i(0), i(2))))
      .and(expect.same(ok(CBytes(hex"ff")), run(Op.IntToBytes, i(255), i(1))))
      .and(expect.same(ok(CBytes(hex"00ffff")), run(Op.IntToBytes, i(65535), i(3))))
  }

  pureTest("hex_to_int reads 0x text and bytes alike, unsigned and arbitrarily wide; malformed text is a Domain error") {
    // metakit's HexOpsSuite vectors; text reaches hex_to_int when a program builds it, e.g. with cat
    val vectors = List(
      "0x"                   -> BigInt(0),
      "0x00"                 -> BigInt(0),
      "0xff"                 -> BigInt(255),
      "0x0100"               -> BigInt(256),
      "0x00ff"               -> BigInt(255),
      "0xdeadbeef"           -> BigInt(3735928559L),
      "0xffffffffffffffff"   -> BigInt("18446744073709551615"),
      "0x010000000000000000" -> BigInt("18446744073709551616"),
      ("0x" + "f" * 128)     -> (BigInt(2).pow(512) - 1)
    )
    vectors.map {
      case (h, n) =>
        expect
          .same(ok(CanonicalGens.int(n)), run(Op.HexToInt, t(h)))
          .and(expect.same(ok(CanonicalGens.int(n)), run(Op.HexToInt, CBytes(ByteVector.fromValidHex(h.drop(2))))))
    }
      .foldLeft(success)(_ and _)
      .and(expect.same(Left(JlvmError.Domain(Op.HexToInt, JlvmError.DomainReason.InvalidHex)), run(Op.HexToInt, t("0xfff"))))
      .and(expect.same(Left(JlvmError.Domain(Op.HexToInt, JlvmError.DomainReason.InvalidHex)), run(Op.HexToInt, t("0xzz"))))
      .and(
        expect.same(
          Left(JlvmError.Type(Op.HexToInt, JlvmError.TypeReason.Expected(Vector(ValueKind.Bytes, ValueKind.Text), ValueKind.Int))),
          run(Op.HexToInt, i(5))
        )
      )
      .and(expect.same(Left(JlvmError.Arity(Op.HexToInt, JlvmError.ArgumentCount.Exactly(1), 0)), run(Op.HexToInt)))
      .and(expect.same(Left(JlvmError.Arity(Op.HexToInt, JlvmError.ArgumentCount.Exactly(1), 2)), run(Op.HexToInt, t("0x01"), t("0x02"))))
  }

  pureTest("hashes of bytes and of UTF-8 text") {
    expect
      .same(
        ok(CBytes(hex"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")),
        run(Op.Sha256, t("abc"))
      )
      .and(expect.same(run(Op.Sha256, t("abc")), run(Op.Sha256, CBytes(hex"616263"))))
      .and(
        expect.same(
          ok(CBytes(hex"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")),
          run(Op.Sha3_256, CBytes(ByteVector.empty))
        )
      )
      .and(
        expect.same(
          ok(CBytes(hex"0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8")),
          run(Op.Blake2b256, CBytes(ByteVector.empty))
        )
      )
      .and(expect(isType(run(Op.Sha256, i(1))), "numbers are not hashed implicitly"))
  }

  pureTest("truthiness, typeof and exists") {
    expect
      .same(ok(False), run(Op.Truthy, q(0, 1)))
      .and(expect.same(ok(True), run(Op.Truthy, q(1, 2))))
      .and(expect.same(ok(True), run(Op.Not, CBytes(ByteVector.empty))))
      .and(expect.same(ok(False), run(Op.Truthy, m())))
      .and(expect.same(ok(t("number")), run(Op.TypeOf, q(1, 2))))
      .and(expect.same(ok(t("bytes")), run(Op.TypeOf, CBytes(hex"00"))))
      .and(expect.same(ok(False), run(Op.Exists, i(1), CNull)))
  }

  // ---- algebraic properties (metakit PropertyBasedSuite), in their strict form

  test("0 and 1 are identities, and * distributes over +") {
    forall(Gen.zip(number, number, number)) {
      case (x, y, z) =>
        val left = run(Op.Add, y, z).flatMap(s => run(Op.Mul, x, s))
        val right = for {
          p <- run(Op.Mul, x, y)
          r <- run(Op.Mul, x, z)
          s <- run(Op.Add, p, r)
        } yield s
        expect
          .same(ok(x), run(Op.Add, x, i(0)))
          .and(expect.same(ok(x), run(Op.Mul, x, i(1))))
          .and(expect.same(left, right))
    }
  }

  pureTest("booleans are not numbers: arithmetic on them is a type error") {
    expect(isType(run(Op.Add, i(5), True)), "5 + true")
      .and(expect(isType(run(Op.Add, i(5), False)), "5 + false"))
      .and(expect(isType(run(Op.Mul, True, i(2))), "true * 2"))
      .and(expect(isType(run(Op.Sub, i(1), False)), "1 - false"))
  }

  test("max and min are their greatest and least arguments, and are idempotent") {
    forall(Gen.nonEmptyListOf(number).map(_.toVector)) { xs =>
      // each number has one canonical form, so the greatest and least arguments are single values
      val valued = xs.map(x => x -> Values.number(x).getOrElse(unexpected(x, "a number")))
      val greatest = valued.reduce((a, b) => if (b._2.compare(a._2) > 0) b else a)._1
      val least = valued.reduce((a, b) => if (b._2.compare(a._2) < 0) b else a)._1
      expect
        .same(ok(greatest), run(Op.Max, xs*))
        .and(expect.same(ok(least), run(Op.Min, xs*)))
        .and(expect.same(ok(xs.head), run(Op.Max, xs.head, xs.head)))
        .and(expect.same(ok(xs.head), run(Op.Min, xs.head, xs.head)))
    }
  }

  test("unique keeps the first occurrence of each element, in order, so it never lengthens") {
    val element = Gen.oneOf(Gen.choose(-3, 3).map(n => i(n.toLong)), CanonicalGens.value(1))
    forall(Gen.listOf(element)) { vs =>
      expect.same(ok(a(vs.distinct*)), run(Op.Unique, a(vs*)))
    }
  }

  test("abs is the magnitude, idempotent, and either x or -x") {
    forall(number) { x =>
      val magnitude = CanonicalValue.number(Values.number(x).getOrElse(unexpected(x, "a number")).abs).fixture
      val r = run(Op.Abs, x)
      expect
        .same(ok(magnitude), r)
        .and(expect.same(r, r.flatMap(run(Op.Abs, _))))
        .and(expect(r == ok(x) || r == run(Op.Sub, x), s"abs($x) is x or -x"))
    }
  }

  test("slice follows JavaScript bounds and keeps order; flatten of singleton arrays is the identity") {
    forall(Gen.zip(Gen.listOf(Gen.choose(-9, 9)), Gen.choose(-12, 12), Gen.choose(-12, 12))) {
      case (ns, from, until) =>
        val vs = ns.map(n => i(n.toLong)).toVector
        def bound(k: Int): Int = if (k < 0) math.max(0, vs.size + k) else math.min(k, vs.size)
        expect
          .same(ok(a(vs.slice(bound(from), bound(until))*)), run(Op.Slice, a(vs*), i(from.toLong), i(until.toLong)))
          .and(expect.same(ok(a(vs*)), run(Op.Flatten, a(vs.map(v => a(v))*))))
    }
  }

  test("the length of a cat of texts is the sum of their lengths, in code points") {
    forall(Gen.zip(CanonicalGens.text, CanonicalGens.text)) {
      case (x, y) =>
        val expected = (Values.codePoints(x).size + Values.codePoints(y).size).toLong
        expect.same(ok(i(expected)), run(Op.Cat, t(x), t(y)).flatMap(run(Op.Length, _)))
    }
  }

  test("lower and upper change only ASCII letters, code point by code point") {
    forall(CanonicalGens.text) { s =>
      val cps = Values.codePoints(s)
      def mapped(f: Int => Int) = ok(t(Values.fromCodePoints(cps.map(f))))
      expect
        .same(mapped(c => if (c >= 'A' && c <= 'Z') c + 32 else c), run(Op.Lower, t(s)))
        .and(expect.same(mapped(c => if (c >= 'a' && c <= 'z') c - 32 else c), run(Op.Upper, t(s))))
    }
  }

  // metakit's cross-language ordering vectors, in code-point order (jlvm.md 5.4). metakit sorted by UTF-16 code units,
  // which puts U+1F600 before U+E000; code-point order puts U+E000 first.
  pureTest("keys, values and entries follow the code-point order of the keys (cross-language ordering vectors)") {
    val zam = m("z" -> i(1), "a" -> i(3), "m" -> i(2))
    val mixed = m("\ue000" -> i(4), "\ud83d\ude00" -> i(3), "2" -> i(2), "10" -> i(1))
    val unnormalised = m("\u00e9" -> i(1), "e\u0301" -> i(2), "e" -> i(3), "" -> i(4))
    expect
      .same(ok(a(i(3), i(2), i(1))), run(Op.Values, zam))
      .and(expect.same(ok(a(a(t("a"), i(3)), a(t("m"), i(2)), a(t("z"), i(1)))), run(Op.Entries, zam)))
      .and(expect.same(ok(a(t("10"), t("2"), t("\ue000"), t("\ud83d\ude00"))), run(Op.Keys, mixed)))
      .and(expect.same(ok(a(i(1), i(2), i(4), i(3))), run(Op.Values, mixed)))
      .and(
        expect.same(
          ok(a(a(t("10"), i(1)), a(t("2"), i(2)), a(t("\ue000"), i(4)), a(t("\ud83d\ude00"), i(3)))),
          run(Op.Entries, mixed)
        )
      )
      .and(expect.same(ok(a(t(""), t("e"), t("e\u0301"), t("\u00e9"))), run(Op.Keys, unnormalised)))
  }

  /** Code-point order, independently: the keys' UTF-8 bytes, unsigned. */
  private val utf8Order: Ordering[String] = (x, y) => java.util.Arrays.compareUnsigned(x.getBytes(UTF_8), y.getBytes(UTF_8))

  /** keys, values and entries of the map of `ks` (each key to its index), against the keys sorted by their UTF-8. */
  private def listsInOrder(ks: Vector[String]): weaver.Expectations = {
    val o = m(ks.zipWithIndex.map((k, n) => k -> i(n.toLong))*)
    val sorted = ks.zipWithIndex.sortBy(_._1)(using utf8Order)
    expect
      .same(ok(a(sorted.map((k, _) => t(k))*)), run(Op.Keys, o))
      .and(expect.same(ok(a(sorted.map((_, n) => i(n.toLong))*)), run(Op.Values, o)))
      .and(expect.same(ok(a(sorted.map((k, n) => a(t(k), i(n.toLong)))*)), run(Op.Entries, o)))
  }

  test("keys, values and entries list any map in the order of its keys' UTF-8 bytes, each key with its value") {
    // either side of every UTF-8 width boundary and of the surrogate range, prefixes and the empty key
    val char = Gen.oneOf("a", "b", "\u007f", "\u0080", "\u07ff", "\u0800", "\ud7ff", "\ue000", "\uffff", "\ud800\udc00", "\udbff\udfff")
    val key = Gen.choose(0, 5).flatMap(l => Gen.listOfN(l, char).map(_.mkString))
    forall(Gen.listOf(key).map(_.distinct.toVector))(listsInOrder)
  }

  pureTest("keys, values and entries list a map whose UTF-16 and code-point orders turn under a long shared prefix") {
    // every string of 1 to 6 letters of a, U+E000 and U+10000 after a 256-unit prefix: UTF-16 order puts U+10000 (a
    // surrogate pair) first of the two, code-point order last, so the map's own order turns under every shared node
    val letters = Vector("a", "\ue000", "\ud800\udc00")
    val suffixes = (1 to 6).scanLeft(Vector(""))((level, _) => level.flatMap(s => letters.map(s + _))).flatten.drop(1)
    listsInOrder(suffixes.map("p" * 256 + _).toVector)
  }
}
