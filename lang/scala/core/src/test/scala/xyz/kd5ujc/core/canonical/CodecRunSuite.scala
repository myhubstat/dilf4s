package xyz.kd5ujc.core.canonical

import scala.compiletime.testing.typeChecks

import xyz.kd5ujc.core.canonical.CanonicalValue._

import weaver.SimpleIOSuite

/**
 * The typed encoders' run (`Codec.run`): an encoding is one of the run's own instructions, opaque outside `Codec`, so a
 * caller's codec builds one only from the codecs' own steps, each of which the run charges, and never hands the run a
 * value it has not charged, nor reads or replaces what it has charged.
 */
object CodecRunSuite extends SimpleIOSuite {

  pureTest("an encoding and an entry are built only from the codecs' own steps") {
    expect(typeChecks("Codec.leveled[Boolean]((b, level) => Codec.bool.encodeAt(b, level), CanonicalDecoder.bool)"), "a codec's step")
      .and(
        expect(
          typeChecks(
            "Codec.leveled[Boolean]((b, level) => Codec.record(level)(inner => List(Codec.field(\"a\", Codec.bool, b, inner))), CanonicalDecoder.bool)"
          ),
          "a record of the codecs' entries"
        )
      )
      .and(expect(!typeChecks("Codec.Node.Built(CanonicalValue.CBool(true))"), "an instruction of the run built"))
      .and(expect(!typeChecks("Codec.Field.Absent"), "an absent entry built"))
      .and(
        expect(
          !typeChecks("Codec.Field.Keyed(\"a\", Codec.Node.Whole(CanonicalValue.CBool(true)))"),
          "an entry built from an instruction of the run"
        )
      )
  }

  pureTest("a record of no fields and an array and a map of no members are each their own node, weighing 1") {
    val none = Codec.leveled[Unit](
      (_, level) => Codec.record(level)(_ => Nil),
      CanonicalDecoder.record(List.empty[String])(_ => CanonicalDecoder.decoded(()))
    )
    val empty = Right(EmptyMap)
    expect
      .same(empty, none.encodeWithin((), 1))
      .and(expect.same(Left(Cbor.TooLarge(0)), none.encodeWithin((), 0)))
      .and(expect.same(Right(EmptyArray), Codec.vector(Codec.bool, 0, None).encodeWithin(Vector.empty, 1)))
      .and(expect.same(Left(Cbor.TooLarge(0)), Codec.vector(Codec.bool, 0, None).encodeWithin(Vector.empty, 0)))
      .and(expect.same(empty, Codec.textMap(Codec.bool).encodeWithin(CanonicalEntries.empty, 1)))
      .and(expect.same(Left(Cbor.TooLarge(0)), Codec.textMap(Codec.bool).encodeWithin(CanonicalEntries.empty, 0)))
  }
}
