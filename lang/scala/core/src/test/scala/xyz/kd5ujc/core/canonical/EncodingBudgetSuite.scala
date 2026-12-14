package xyz.kd5ujc.core.canonical

import scala.compiletime.testing.typeChecks

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.jlvm.{JlvmArray, JlvmExpr, JlvmLit}
import xyz.kd5ujc.models.merkle.MerkleInclusion
import xyz.kd5ujc.test.fixture

import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/**
 * The typed encoders' weight budget (canonical-encoding.md section 2), as Rust's `encoding_budget` tests pin it: every
 * node a model's value keeps is charged as it is built, so a value heavier than the budget is refused as `TooLarge`,
 * its limit the budget as applied, before more than the budget is built. The default is the proof weight, 2^24; a
 * caller gives its own. Every refusal is compared whole.
 */
object EncodingBudgetSuite extends SimpleIOSuite {

  private val Default = Codec.DefaultEncodingWeight

  private val Ceiling = Cbor.MaxEncodedBytes.toLong

  private def tooLarge(limit: Long): Either[Codec.Refusal, CanonicalValue] = Left(Cbor.TooLarge(limit.toInt))

  private def mismatch(reason: SchemaReason): Either[Codec.Refusal, CanonicalValue] = Left(CanonicalError.TypeMismatch(reason))

  pureTest("the default budget is the proof weight, and a value at it encodes") {
    val at = ByteVector.low(Default - 1)
    val past = ByteVector.low(Default)
    expect
      .same(1L << 24, Default)
      .and(expect.same(xyz.kd5ujc.models.limits.MaxProofWeight.toLong, Default))
      .and(expect.same(Right(Default), Codec.bytes.encode(at).map(_.weight)))
      .and(expect.same(tooLarge(Default), Codec.bytes.encode(past)))
      .and(expect.same(Right(Default + 1), Codec.bytes.encodeWithin(past, Default + 1).map(_.weight)))
      .and(expect.same(Right(Default), Codec.bytes.encodeWithin(at, Default).map(_.weight)))
      // a budget of 0 is 0, which no value fits, never the default; a budget below 0 is 0
      .and(expect.same(tooLarge(0), Codec.bytes.encodeWithin(ByteVector.empty, 0)))
      .and(expect.same(tooLarge(0), Codec.bytes.encodeWithin(ByteVector.empty, -1)))
      .and(expect.same(tooLarge(0), Codec.bytes.encodeWithin(ByteVector.empty, Long.MinValue)))
  }

  pureTest("a caller's budget is charged the value's weight exactly") {
    val model = MerkleInclusion(3, 9, Vector.fill(4)(ByteVector.fill(32)(7)))
    val value = MerkleInclusion.codec.encode(model).fixture
    val w = value.weight
    expect
      .same(Right(value), MerkleInclusion.codec.encodeWithin(model, w))
      .and(expect.same(tooLarge(w - 1), MerkleInclusion.codec.encodeWithin(model, w - 1)))
      .and(expect.same(tooLarge(0), MerkleInclusion.codec.encodeWithin(model, 0)))
      .and(expect.same(Right(value), MerkleInclusion.codec.canonical.canonical(model)))
  }

  pureTest("a budget past the ceiling is applied as the ceiling, and the default as the default") {
    expect
      .same(Ceiling, Codec.Level.root(Long.MaxValue).budget)
      .and(expect.same(Ceiling, Codec.Level.root(Ceiling + 10).budget))
      .and(expect.same(Default, Codec.Level.Root.budget))
      .and(expect.same(0L, Codec.Level.root(-5).budget))
      .and(expect.same(2147483639L, Ceiling))
  }

  pureTest("the budget is the run's: a codec that hands its children another level is held to it") {
    // a caller's codec that encodes its child from a root of its own
    val rerooted = Codec.leveled[Boolean]((b, _) => Codec.bool.encodeAt(b, Codec.Level.Root), CanonicalDecoder.bool)
    expect
      .same(tooLarge(0), rerooted.encodeWithin(true, 0))
      .and(expect.same(Right(CBool(true)), rerooted.encodeWithin(true, 1)))
      .and(expect.same(tooLarge(5), Codec.vector(rerooted, 0, None).encodeWithin(Vector.fill(5)(true), 5)))
  }

  pureTest("a caller's codec reaches the run only through the codecs' own steps, each charging what it builds") {
    // a record whose first field is a value built whole, then a field whose codec refuses it: the first's charge
    // settles the record at the budget
    val pair = Codec.leveled[Boolean](
      (_, level) =>
        Codec.record(level)(inner =>
          List(Codec.field("a", Codec.any, CBytes(ByteVector.low(10)), inner), Codec.field("b", Codec.intIn(0, 0), 1, inner))
        ),
      CanonicalDecoder.bool
    )
    val zero = Some(IntegerBound.of(0))
    expect
      .same(tooLarge(5), pair.encodeWithin(true, 5))
      .and(expect.same(mismatch(SchemaReason.IntegerRange(false, 1, zero, zero)), pair.encodeWithin(true, Default)))
      // the tally is the run's own: built from the codecs' steps, never from a state a caller writes, reads or replaces
      .and(
        expect(typeChecks("Codec.leveled[Boolean]((b, level) => Codec.bool.encodeAt(b, level), CanonicalDecoder.bool)"), "a codec's step")
      )
      .and(
        expect(
          !typeChecks("Codec.encoded(Codec.Node.Whole(CanonicalValue.CBool(true)), Nil, 0L, 0L, 99L)"),
          "a tally a caller sets"
        )
      )
      .and(expect(!typeChecks("Codec.Frame.InRecord(\"a\", Nil, Nil, 0L, 0L)"), "a record's charges a caller sets"))
      .and(expect(!typeChecks("Codec.Node.Fields(Nil, Nil, 1L, 0L)"), "a record's charges replaced"))
  }

  pureTest("a record's key is charged as a text is: an unpaired surrogate three bytes, kept or dropped") {
    def keyed(k: String): Codec[CanonicalValue] =
      Codec
        .leveled[CanonicalValue]((v, level) => Codec.record(level)(inner => List(Codec.field(k, Codec.any, v, inner))), Codec.any.decoder)
    // a key of 5,592,405 low surrogates is charged 16,777,215 bytes: with its head and its null, one past the allowance
    val lows = "\udc00" * 5592405
    expect
      // {k: true}: its node (1), its key (1 + 3) and its value (1)
      .same(tooLarge(5), keyed("\udc00").encodeWithin(CBool(true), 5))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), keyed("\udc00").encodeWithin(CBool(true), 6)))
      .and(expect.same(tooLarge(5), keyed("\ud800").encodeWithin(CBool(true), 5)))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), keyed("\ud800").encodeWithin(CBool(true), 6)))
      // {k: null} drops its field: its key and its null, against the allowance
      .and(expect.same(tooLarge(Default), keyed(lows).encodeWithin(CNull, 1)))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), keyed(lows.drop(1)).encodeWithin(CNull, 1)))
  }

  pureTest("an array's reach is its head and a byte for each element: 2^31 - 14 elements fit the ceiling, one more does not") {
    expect(Cbor.arrayFits(Ceiling - 5), "an array of the ceiling less its 5-byte head fits")
      .and(expect(!Cbor.arrayFits(Ceiling - 4), "one more element does not"))
      .and(expect(Cbor.arrayFits(23) && !Cbor.arrayFits(Ceiling), "a 1-byte head, and the ceiling itself"))
  }

  pureTest("a value heavier than the ceiling is refused under every budget") {
    // a value sharing its parts: 64 levels of pairs over one byte string weigh past 2^63 - 1, saturating there
    val shared = (1 to 64).foldLeft(CBytes(ByteVector(0)): CanonicalValue)((v, _) => CanonicalValue.array(Vector(v, v)).fixture)
    expect
      .same(Weight.Max, shared.weight)
      .and(expect.same(tooLarge(Ceiling), Codec.any.encodeWithin(shared, Long.MaxValue)))
      .and(expect.same(tooLarge(Ceiling), Codec.vector(Codec.any, 0, None).encodeWithin(Vector(shared), Long.MaxValue)))
  }

  pureTest("an array's length is charged before any element is encoded") {
    // each element is refused by its range, but the array is longer than the budget left: TooLarge first
    val outOfRange = Vector.fill(11)(5)
    val zeros = Codec.vector(Codec.intIn(0, 0), 0, None)
    expect
      .same(tooLarge(10), zeros.encodeWithin(outOfRange, 10))
      .and(
        expect.same(
          mismatch(SchemaReason.IntegerRange(false, 3, Some(IntegerBound.of(0)), Some(IntegerBound.of(0)))),
          zeros.encodeWithin(outOfRange, 12)
        )
      )
      // its node and one per element: 12 for 11 elements
      .and(expect.same(Right(12L), zeros.encodeWithin(Vector.fill(11)(0), 12).map(_.weight)))
      .and(expect.same(tooLarge(11), zeros.encodeWithin(Vector.fill(11)(0), 11)))
  }

  pureTest("a null at the root is charged there, and a null element by its array") {
    expect
      .same(tooLarge(0), Codec.any.encodeWithin(CNull, 0))
      .and(expect.same(Right(CNull), Codec.any.encodeWithin(CNull, 1)))
      .and(expect.same(tooLarge(2), Codec.vector(Codec.any, 0, None).encodeWithin(Vector(CNull, CNull), 2)))
      .and(expect.same(Right(3L), Codec.vector(Codec.any, 0, None).encodeWithin(Vector(CNull, CNull), 3).map(_.weight)))
  }

  pureTest("an integer is checked by its width, then its weight") {
    val unbounded = Codec.intRange(None, None)
    val wide = BigInt(1) << CanonicalValue.MaxIntegerBits
    val narrowest = -(BigInt(1) << CanonicalValue.MaxIntegerBits)
    val two = BigInt(1) << 64
    expect
      .same(Left(CanonicalError.IntegerTooWide(CanonicalValue.MaxIntegerBits.toLong)), unbounded.encodeWithin(wide, 0))
      .and(expect.same(Right(1L + CanonicalValue.MaxIntegerBits / 64), unbounded.encodeWithin(narrowest, Long.MaxValue).map(_.weight)))
      .and(
        expect.same(
          Left(CanonicalError.IntegerTooWide(CanonicalValue.MaxIntegerBits.toLong)),
          unbounded.encodeWithin(narrowest * 2, Long.MaxValue)
        )
      )
      .and(expect.same(tooLarge(1), unbounded.encodeWithin(two, 1)))
      .and(expect.same(Right(2L), unbounded.encodeWithin(two, 2).map(_.weight)))
  }

  pureTest("a map's dropped nulls are charged to an allowance of the budget or the default") {
    val map = Codec.textMap(Codec.any)
    val one = CanonicalEntries.from(List("k" -> (CNull: CanonicalValue))).fixture
    val long = CanonicalEntries.from(List("k" * Default.toInt -> (CNull: CanonicalValue))).fixture
    val empty = CanonicalValue.map(Nil).fixture
    expect
      // the map's own node is kept; its null member and key are dropped, charged apart
      .same(Right(empty), map.encodeWithin(one, 1))
      // the key's length, its node and the null's: 2^24 + 2, past an allowance of 2^24
      .and(expect.same(tooLarge(Default), map.encodeWithin(long, 1)))
      .and(expect.same(Right(empty), map.encodeWithin(long, 1L << 25)))
      .and(expect.same(tooLarge(0), map.encodeWithin(one, 0)))
  }

  pureTest("a map's values are encoded, and decoded, one at a time in the encoded keys' order, not the map's own") {
    // "aa" comes before "z" in a map's own order, but "z"'s encoding is shorter, so it is written, and read, first
    val zeros = Codec.textMap(Codec.intIn(0, 0))
    val zero = Some(IntegerBound.of(0))
    def range(bits:  Int) = SchemaReason.IntegerRange(false, bits, zero, zero)
    def entries(kvs: (String, Int)*) = CanonicalEntries.from(kvs).fixture
    val both = entries("aa" -> 1, "z" -> 5)
    val first = entries("aa" -> 1, "z" -> 0)
    val form = CanonicalValue.map(List("aa" -> CInt(1L), "z" -> CInt(5L))).fixture
    val fits = entries("aa" -> 0, "z" -> 0)
    expect
      .same(mismatch(range(3)), zeros.encodeWithin(both, Default))
      // the map's own node (1), then "z"'s value (1) and key (2), before "aa"'s value is taken
      .and(expect.same(tooLarge(1), zeros.encodeWithin(first, 1)))
      .and(expect.same(tooLarge(3), zeros.encodeWithin(first, 3)))
      .and(expect.same(mismatch(range(1)), zeros.encodeWithin(first, 4)))
      // a refused value at the shorter key, before the longer key passes the budget
      .and(expect.same(mismatch(range(3)), zeros.encodeWithin(entries("aa" -> 0, "z" -> 5), 3)))
      // one UTF-8 length in code-point order; the UTF-8 length, not the UTF-16 one; and code-point order, not the map's
      // UTF-16 order, where a supplementary code point meets one in U+E000..U+FFFF
      .and(expect.same(mismatch(range(3)), zeros.encodeWithin(entries("b" -> 1, "a" -> 5), Default)))
      .and(expect.same(mismatch(range(1)), zeros.encodeWithin(entries("😀" -> 5, "abc" -> 1), Default)))
      .and(expect.same(mismatch(range(1)), zeros.encodeWithin(entries("\ud800\udc00" -> 5, "\ue000a" -> 1), Default)))
      // every value within it: its weight at the budget, and one under it the longer key's charge passes it
      .and(expect.same(Right(8L), zeros.encodeWithin(fits, 8).map(_.weight)))
      .and(expect.same(tooLarge(7), zeros.encodeWithin(fits, 7)))
      .and(
        expect.same(
          Left(DecodeFailure(List(PathSegment.Key(Preview.of("z"))), DecodeReason.IntegerRange(false, 3, zero, zero))),
          zeros.decoder.decode(form)
        )
      )
  }

  pureTest("a map past the entries its budget and allowance left hold is refused by its count as it opens") {
    // "a"'s map drops a null under a key of 2^24 - 12 bytes, its weight and the null's 2^24 - 10, which leaves the
    // allowance 10. Within a budget of 20, "b"'s map opens with 15 of it left (the outer map's node, "a"'s, "a" and
    // "b"'s): room for 7 kept entries at 2 each and 5 dropped ones, 12 in all
    val zero = Some(IntegerBound.of(0))
    val outside = CanonicalError.TypeMismatch(SchemaReason.IntegerRange(false, 1, zero, zero))
    // a value of "b"'s taken is refused: null passes, and 1 is outside 0..0
    val nullsOnly = Codec[CanonicalValue](v => Either.cond(v == CNull, v, outside), Codec.any.decoder)
    val nested = Codec.textMap(Codec.textMap(nullsOnly))
    val spent = CanonicalEntries.from(List("k" * (Default.toInt - 12) -> (CNull: CanonicalValue))).fixture
    def spentThen(n: Int, v: CanonicalValue) =
      CanonicalEntries.from(List("a" -> spent, "b" -> CanonicalEntries.from(List.tabulate(n)(i => s"k${10 + i}" -> v)).fixture)).fixture
    expect
      .same(tooLarge(20), nested.encodeWithin(spentThen(13, CNull), 20))
      .and(expect.same(tooLarge(Default), nested.encodeWithin(spentThen(12, CNull), 20)))
      .and(expect.same(Right("a26161a06162a0"), nested.encodeWithin(spentThen(2, CNull), 20).map(Cbor.encode(_).fixture.toHex)))
      // 13 values that would be refused: the count is refused first, before any value is taken; 12 are taken
      .and(expect.same(tooLarge(20), nested.encodeWithin(spentThen(13, CInt(1L)), 20)))
      .and(expect.same(Left(outside), nested.encodeWithin(spentThen(12, CInt(1L)), 20)))
      // 4096 of them, where 12 fit: refused as "b" opens, before its keys are ordered or measured
      .and(expect.same(tooLarge(20), nested.encodeWithin(spentThen(4096, CInt(1L)), 20)))
      // the map's own node is charged before its count: a budget of 0 is passed at the outer map's
      .and(expect.same(tooLarge(0), nested.encodeWithin(spentThen(13, CNull), 0)))
  }

  pureTest("a map's key with an unpaired surrogate takes its place as its own code point, and is refused at the close") {
    // "\ud800" is three bytes long as charged, so it comes after "ab" and before "abcd"; U+D800 before U+E000
    val zeros = Codec.textMap(Codec.intIn(0, 0))
    val zero = Some(IntegerBound.of(0))
    def range(bits:  Int) = SchemaReason.IntegerRange(false, bits, zero, zero)
    def entries(kvs: (String, Int)*) = CanonicalEntries.from(kvs).fixture
    expect
      .same(mismatch(range(3)), zeros.encodeWithin(entries("abcd" -> 1, "\ud800" -> 5, "ab" -> 0), Default))
      .and(expect.same(mismatch(range(3)), zeros.encodeWithin(entries("\ue000" -> 1, "\ud800" -> 5), Default)))
      .and(expect.same(mismatch(range(3)), zeros.encodeWithin(entries("\ud800\udc00" -> 1, "\ud800a" -> 5), Default)))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), zeros.encodeWithin(entries("\ud800" -> 0, "a" -> 0), Default)))
  }

  pureTest("a record's dropped null field is charged apart, and its own node and kept keys against the budget") {
    // {"lit": null} drops its field: its own node is kept (1), its key and null dropped (5)
    val lit: JlvmExpr = JlvmLit(CNull)
    expect
      .same(Right(CanonicalValue.map(Nil).fixture), JlvmExpr.codec.encodeWithin(lit, 1))
      .and(expect.same(tooLarge(0), JlvmExpr.codec.encodeWithin(lit, 0)))
      // {"lit": 1}: its node, its key (4) and its value (1)
      .and(expect.same(tooLarge(5), JlvmExpr.codec.encodeWithin(JlvmLit(CInt(1L)), 5)))
      .and(expect.same(Right(6L), JlvmExpr.codec.encodeWithin(JlvmLit(CInt(1L)), 6).map(_.weight)))
  }

  pureTest("a text is charged once before its content, and a byte string after its size") {
    val hex = Codec.sizedMatching(TextPattern.Hex, 0, None)
    expect
      .same(Right(CanonicalValue.text("ab").fixture), hex.encodeWithin("ab", 3))
      .and(expect.same(tooLarge(2), hex.encodeWithin("ab", 2)))
      .and(expect.same(tooLarge(2), Codec.matching(TextPattern.Hex).encodeWithin("zz", 2)))
      .and(expect.same(tooLarge(2), Codec.sizedText(0, Some(1)).encodeWithin("zz", 2)))
      .and(expect.same(Right(CanonicalValue.text("zz").fixture), Codec.text.encodeWithin("zz", 3)))
      .and(expect.same(tooLarge(1), Codec.literalText("x").encodeWithin("x", 1)))
      // a text's UTF-8 length: two bytes for é
      .and(expect.same(tooLarge(2), Codec.text.encodeWithin("é", 2)))
      .and(expect.same(Right(3L), Codec.text.encodeWithin("é", 3).map(_.weight)))
      // an unpaired surrogate is charged first, three bytes as TypeScript charges it, and refused by its content
      // within the budget; a pair is four
      .and(expect.same(tooLarge(3), Codec.text.encodeWithin("\ud800", 3)))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), Codec.text.encodeWithin("\ud800", 4)))
      .and(expect.same(tooLarge(3), Codec.text.encodeWithin("\udc00", 3)))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), Codec.text.encodeWithin("\udc00", 4)))
      .and(expect.same(tooLarge(4), Codec.text.encodeWithin("\udc00\ud800a", 4)))
      .and(expect.same(tooLarge(7), Codec.text.encodeWithin("\udc00\ud800a", 7)))
      .and(expect.same(Left(CanonicalError.UnpairedSurrogate), Codec.text.encodeWithin("\udc00\ud800a", 8)))
      .and(expect.same(tooLarge(4), Codec.text.encodeWithin("\ud83d\ude00", 4)))
      .and(expect.same(Right(5L), Codec.text.encodeWithin("\ud83d\ude00", 5).map(_.weight)))
      // a map's key is charged as a text is
      .and(
        expect.same(
          tooLarge(4),
          Codec.textMap(Codec.text).encodeWithin(CanonicalEntries.from(List("\ud800" -> "")).fixture, 4)
        )
      )
      .and(
        expect.same(
          Left(CanonicalError.UnpairedSurrogate),
          Codec.textMap(Codec.text).encodeWithin(CanonicalEntries.from(List("\ud800" -> "")).fixture, 6)
        )
      )
      // a byte string's size first, then the budget
      .and(
        expect.same(mismatch(SchemaReason.ByteLength(5, 0, Some(1))), Codec.sizedBytes(0, Some(1)).encodeWithin(ByteVector.low(5), 2))
      )
      .and(expect.same(tooLarge(5), Codec.sizedBytes(0, None).encodeWithin(ByteVector.low(5), 5)))
  }

  pureTest("a model that holds a caller's value many times is refused before more than the budget is built") {
    // a megabyte held 100 times: 100 MiB of value, refused at the default budget once 16 of them are charged
    val megabyte: CanonicalValue = CBytes(ByteVector.low(1L << 20))
    val many: JlvmExpr = JlvmArray(Vector.fill(100)(JlvmLit(megabyte)))
    val fits: JlvmExpr = JlvmArray(Vector.fill(15)(JlvmLit(megabyte)))
    expect
      .same(tooLarge(Default), JlvmExpr.codec.encode(many))
      .and(expect.same(Right(15 * (megabyte.weight + 5) + 1 + 4 + 1), JlvmExpr.codec.encode(fits).map(_.weight)))
      .and(expect.same(Right(Right(fits)), JlvmExpr.codec.encode(fits).map(JlvmExpr.codec.decoder.decode)))
  }

  pureTest("a byte string is charged by its size before it is copied flat: one 64 KiB chunk doubled to 4 GiB is refused") {
    // 16 appends of a rope to itself: 2^32 bytes, which copied flat would not fit one array
    val chunk = ByteVector.fill(1L << 16)(1)
    val rope = (1 to 16).foldLeft(chunk)((b, _) => b ++ b)
    val two = chunk ++ chunk
    expect
      .same(1L << 32, rope.size)
      .and(expect.same(tooLarge(1000), Codec.bytes.encodeWithin(rope, 1000)))
      .and(expect.same(tooLarge(Default), Codec.bytes.encode(rope)))
      .and(expect.same(tooLarge(Ceiling), Codec.bytes.encodeWithin(rope, Long.MaxValue)))
      .and(expect.same(tooLarge(Default), Codec.vector(Codec.bytes, 0, None).encode(Vector.fill(3)(rope))))
      .and(expect.same(tooLarge(1000), Codec.sizedBytes(0, None).encodeWithin(rope, 1000)))
      // its size bound first, then its charge
      .and(
        expect.same(
          mismatch(SchemaReason.ByteLength(1L << 32, 0, Some(1 << 17))),
          Codec.sizedBytes(0, Some(1L << 17)).encodeWithin(rope, 1000)
        )
      )
      // within the budget, copied flat once charged
      .and(expect.same(tooLarge(1L << 17), Codec.bytes.encodeWithin(two, 1L << 17)))
      .and(expect.same(Right(CBytes(two)), Codec.bytes.encodeWithin(two, (1L << 17) + 1)))
  }
}
