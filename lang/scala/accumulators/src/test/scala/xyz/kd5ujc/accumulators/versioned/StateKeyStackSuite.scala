package xyz.kd5ujc.accumulators.versioned

import xyz.kd5ujc.accumulators.versioned.Harness._
import xyz.kd5ujc.core.canonical._
import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.versioned_trie.{StateKey => SchemaStateKey}
import xyz.kd5ujc.test.stack.StackProbe

import weaver.SimpleIOSuite

/**
 * A state key of any length is matched and refused in constant stack (`java.util.regex` recursed once per segment, so
 * a key of about 1,200 one-character segments, a few thousand once the JIT had compiled it, overflowed a 1 MiB stack on
 * JDK 21, on decode and on encode). Each read runs on a 128 KiB stack, a quarter of [[StackProbe.Bytes]]. The schema's
 * `state-key` is refused by its size before its pattern reads it, so a delta or snapshot chunk holding an over-long key
 * is malformed, by that key's size.
 */
object StateKeyStackSuite extends SimpleIOSuite {

  private val Stack = 128L * 1024

  /** A million and one characters: `a`, then 500,000 times `/a`. */
  private val many = "a" + "/a" * 500000
  private val badEnd = many.dropRight(1) + "A"
  private val emptyLast = many + "/"

  private val tooLong: Long = many.length.toLong
  private val bySize = DecodeReason.TextLength(tooLong, 1, Some(StateKey.MaxLength))

  private def obj(es: (String, CanonicalValue)*): CanonicalValue = get(CanonicalValue.map(es.toList))
  private def arr(vs: CanonicalValue*): CanonicalValue = get(CanonicalValue.array(vs.toVector))

  private val head =
    obj("v" -> CanonicalValue.CBytes(vk(1L)), "s" -> CanonicalValue.CBytes(T.empty.bytes), "h" -> CanonicalValue.CBytes(T.empty.bytes))

  private def at(steps: PathSegment*): List[PathSegment] = steps.toList
  private def k(name:   String): PathSegment = PathSegment.Key(Preview.of(name))

  test("the state-key pattern reads a key of a million characters in constant stack") {
    StackProbe.fitsIn(Stack, "the pattern")(
      (TextPattern.StateKey.matches(many), TextPattern.StateKey.matches(badEnd), TextPattern.StateKey.matches(emptyLast))
    ) {
      case (whole, bad, empty) =>
        expect(whole, "the well-formed key matches")
          .and(expect(!bad, "a key whose last character is not in the grammar does not"))
          .and(expect(!empty, "a key ending in an empty segment does not"))
    }
  }

  test("the pattern's own codec refuses a million-character key that breaks it, whole, on encode and on decode") {
    val codec = Codec.matching(TextPattern.StateKey)
    StackProbe.fitsIn(Stack, "the pattern's codec")(
      (codec.encode(badEnd), codec.decoder.decode(text(badEnd)), codec.encode(many).isRight)
    ) {
      case (encoded, decoded, accepted) =>
        expect
          .same(Left(CanonicalError.TypeMismatch(SchemaReason.PatternMismatch(TextPattern.StateKey, Preview.of(badEnd)))), encoded)
          .and(expect.same(Left(DecodeFailure(Nil, DecodeReason.PatternMismatch(TextPattern.StateKey, Preview.of(badEnd)))), decoded))
          .and(expect(accepted, "the well-formed key encodes"))
    }
  }

  test("the schema's state key refuses a million-character key by its size, before its pattern reads it") {
    StackProbe.fitsIn(Stack, "the schema's state key")(
      (
        SchemaStateKey.codec.encode(many),
        SchemaStateKey.codec.encode(badEnd),
        SchemaStateKey.codec.decoder.decode(text(many)),
        SchemaStateKey.codec.decoder.decode(text(badEnd))
      )
    ) {
      case (encoded, encodedBad, decoded, decodedBad) =>
        val refused = Left(CanonicalError.TypeMismatch(SchemaReason.TextLength(tooLong, 1, Some(StateKey.MaxLength))))
        expect
          .same(refused, encoded)
          .and(expect.same(refused, encodedBad))
          .and(expect.same(Left(DecodeFailure(Nil, bySize)), decoded))
          .and(expect.same(Left(DecodeFailure(Nil, bySize)), decodedBad))
    }
  }

  test("a delta upserting or removing a million-character key is malformed by the key's size") {
    val upserting = obj("head" -> head, "upserts" -> arr(obj("k" -> text(badEnd), "v" -> int(1))), "removes" -> arr())
    val removing = obj("head" -> head, "upserts" -> arr(), "removes" -> arr(text(many)))
    StackProbe.fitsIn(Stack, "the deltas")(
      (VersionedTrieWire.decodeDelta[Long, H](upserting), VersionedTrieWire.decodeDelta[Long, H](removing))
    ) {
      case (upserted, removed) =>
        def malformed(path: List[PathSegment]) = Left(VersionedTrieError.Malformed(MalformedReason.Decode(DecodeFailure(path, bySize))))
        expect
          .same(malformed(at(k("upserts"), PathSegment.Index(0), k("k"))), upserted)
          .and(expect.same(malformed(at(k("removes"), PathSegment.Index(0))), removed))
    }
  }

  test("a snapshot state chunk holding a million-character key is malformed by the key's size") {
    val chunk = CanonicalGens.encoded(obj("state" -> arr(obj("k" -> text(badEnd), "v" -> int(1)))))
    StackProbe.fitsIn(Stack, "the chunk")(VersionedTrieWire.decodeChunk[Long, H](chunk)) { decoded =>
      expect.same(
        Left(VersionedTrieError.Malformed(MalformedReason.Decode(DecodeFailure(at(k("state"), PathSegment.Index(0), k("k")), bySize)))),
        decoded
      )
    }
  }
}
