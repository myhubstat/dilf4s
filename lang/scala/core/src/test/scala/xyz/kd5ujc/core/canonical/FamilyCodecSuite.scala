package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.models.codec_errors.PathSegment
import xyz.kd5ujc.models.{codec_errors => wire}
import xyz.kd5ujc.test.fixture

import weaver.SimpleIOSuite

/**
 * The generated error families' codecs (conformance.md section 6): a map of the kind's `"kind"` and fields, decoded by its
 * kind first, cheapest first; and the preview's checked decoder (section 8).
 */
object FamilyCodecSuite extends SimpleIOSuite {

  private final case class Tree(children: Vector[Tree])

  private def txt(s:       String): CanonicalValue = CanonicalValue.text(s).fixture
  private def map(entries: (String, CanonicalValue)*): CanonicalValue = CanonicalValue.map(entries.toList).fixture
  private def int(n:       BigInt): CanonicalValue = CanonicalValue.int(n).fixture

  /** `a` through its codec, canonical CBOR and canonical JSON, and back. */
  private def roundTrips[A](codec: Codec[A], a: A): (Either[Any, A], Either[Any, A]) = {
    val value = codec.encode(a).fixture
    val cbor = Cbor.encode(value).fixture
    val json = CanonicalJson.render(value).fixture
    (
      Cbor.decode(cbor).flatMap(v => codec.decoder.decode(v)),
      CanonicalJson.parse(json).flatMap(v => codec.decoder.decode(v))
    )
  }

  pureTest("a family encodes as a map of its kind and fields, and every kind round trips through CBOR and JSON") {
    val wide: wire.IntegerBound = wire.IntegerBound.Wide(negative = true, 200L)
    val exact: wire.IntegerBound = wire.IntegerBound.Exact((BigInt(1) << 128) - 1)
    val key: wire.StateKeyError = wire.StateKeyError.InvalidSegment(Preview.of("k" * 40), 3L)
    val digits: wire.NumberBound = wire.NumberBound.Digits(10L, 5L)
    val indefinite: wire.UnsupportedItem = wire.UnsupportedItem.IndefiniteLength
    val path: wire.JsonDecoderPath =
      wire.JsonDecoderPath.Path(Vector(wire.PathSegment.Key(Preview.of("a")), wire.PathSegment.Index(3L)), 2L)
    val refusal: wire.SchemaReason =
      wire.SchemaReason.JsonDecoderRefusal(wire.JsonDecoderReason.WrongType(Preview.of("Int"), wire.JsonKind.Text), path)
    expect
      .same(Right("""{"bits":200,"kind":"Wide","negative":true}"""), wire.IntegerBound.codec.encode(wide).flatMap(CanonicalJson.render))
      .and(
        expect.same(
          Right("""{"key":{"head":"kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk","length":40},"kind":"InvalidSegment","segment":3}"""),
          wire.StateKeyError.codec.encode(key).flatMap(CanonicalJson.render)
        )
      )
      .and(
        expect.same(Right("""{"kind":"IndefiniteLength"}"""), wire.UnsupportedItem.codec.encode(indefinite).flatMap(CanonicalJson.render))
      )
      .and(
        expect.same(
          Right(
            """{"kind":"JsonDecoderRefusal","path":{"depth":2,"kind":"Path","segments":[{"key":{"head":"a","length":1},"kind":"Key"},""" +
            """{"index":3,"kind":"Index"}]},"reason":{"actual":"string","expected":{"head":"Int","length":3},"kind":"WrongType"}}"""
          ),
          wire.SchemaReason.codec.encode(refusal).flatMap(CanonicalJson.render)
        )
      )
      .and(expect.same((Right(wide), Right(wide)), roundTrips(wire.IntegerBound.codec, wide)))
      .and(expect.same((Right(exact), Right(exact)), roundTrips(wire.IntegerBound.codec, exact)))
      .and(expect.same((Right(key), Right(key)), roundTrips(wire.StateKeyError.codec, key)))
      .and(expect.same((Right(digits), Right(digits)), roundTrips(wire.NumberBound.codec, digits)))
      .and(expect.same((Right(indefinite), Right(indefinite)), roundTrips(wire.UnsupportedItem.codec, indefinite)))
      .and(expect.same((Right(refusal), Right(refusal)), roundTrips(wire.SchemaReason.codec, refusal)))
  }

  pureTest("a bounded array in a family is refused past its bounds, encoding and decoding") {
    val seventeen = Vector.tabulate(17)(i => wire.PathSegment.Index(i.toLong))
    val path: wire.JsonDecoderPath = wire.JsonDecoderPath.Path(seventeen, 17L)
    val encoded = map(
      "kind"     -> txt("Path"),
      "segments" -> CanonicalValue.array(seventeen.map(s => wire.PathSegment.codec.encode(s).fixture)).fixture,
      "depth"    -> int(17)
    )
    expect
      .same(Left(CanonicalError.TypeMismatch(SchemaReason.ArrayLength(17, 0, Some(16)))), wire.JsonDecoderPath.codec.encode(path))
      .and(
        expect.same(
          Left(DecodeFailure(List(PathSegment.Key(Preview.of("segments"))), DecodeReason.ArrayLength(17, 0, Some(16)))),
          wire.JsonDecoderPath.codec.decoder.decode(encoded)
        )
      )
  }

  pureTest("an enumeration refuses an integer of any width that is no case as UnknownEnumInteger, by its bit length") {
    expect
      .same(
        Left(DecodeFailure(Nil, DecodeReason.UnknownEnumInteger(Preview.of("TrieChildren"), false, 65))),
        xyz.kd5ujc.models.trie.TrieChildren.codec.decoder.decode(int(BigInt(1) << 64))
      )
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.UnknownEnumInteger(Preview.of("TrieChildren"), false, 3))),
          xyz.kd5ujc.models.trie.TrieChildren.codec.decoder.decode(int(7))
        )
      )
  }

  pureTest("a family is decoded by its kind first: a map, the key, a text, one of the kinds; then the kind's keys and fields") {
    val decode = wire.IntegerBound.codec.decoder.decode
    val kindAt = List(PathSegment.Key(Preview.of("kind")))
    expect
      .same(Left(DecodeFailure(Nil, DecodeReason.ExpectedType(Vector(ValueKind.Map), ValueKind.Text))), decode(txt("Wide")))
      .and(expect.same(Left(DecodeFailure(Nil, DecodeReason.MissingKey(Preview.of("kind")))), decode(map("bits" -> int(1)))))
      .and(
        expect.same(
          Left(DecodeFailure(kindAt, DecodeReason.ExpectedType(Vector(ValueKind.Text), ValueKind.Int))),
          decode(map("kind" -> int(1)))
        )
      )
      .and(
        expect.same(
          Left(DecodeFailure(kindAt, DecodeReason.UnknownTextAlternative(Preview.of("Nope")))),
          decode(map("kind" -> txt("Nope"), "extra" -> int(1)))
        )
      )
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.UnknownKeys(1, Preview.of("extra")))),
          decode(map("kind" -> txt("Wide"), "negative" -> CanonicalValue.CBool(true), "bits" -> int(1), "extra" -> int(1)))
        )
      )
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.MissingKey(Preview.of("bits")))),
          decode(map("kind" -> txt("Wide"), "negative" -> CanonicalValue.CBool(true)))
        )
      )
      .and(
        expect.same(
          Left(
            DecodeFailure(
              List(PathSegment.Key(Preview.of("bits"))),
              DecodeReason.IntegerRange(true, 2, Some(IntegerBound.of(129)), Some(IntegerBound.of(MaxSafe)))
            )
          ),
          decode(map("kind" -> txt("Wide"), "negative" -> CanonicalValue.CBool(true), "bits" -> int(-3)))
        )
      )
  }

  pureTest("a preview is decoded exactly as Preview.of could have built it, its refusals in order") {
    val e = "é"
    expect
      .same(Right(Preview.of("a" * 40)), Preview.decoded("a" * 32, 40))
      .and(expect.same(Right(Preview.of("a" * 32)), Preview.decoded("a" * 32, 32)))
      .and(expect.same(Right(Preview.of("a" * 31)), Preview.decoded("a" * 31, 31)))
      .and(expect.same(Right(Preview.of(e * 40)), Preview.decoded(e * 32, 80)))
      .and(expect.same(Right(Preview.of("")), Preview.decoded("", 0)))
      .and(expect.same(Left(wire.PreviewRefusal.HeadTooLong), Preview.decoded("a" * 33, 1)))
      .and(expect.same(Left(wire.PreviewRefusal.LengthBelowHead), Preview.decoded("abc", 2)))
      .and(expect.same(Left(wire.PreviewRefusal.LengthBelowHead), Preview.decoded(e * 32, 63)))
      .and(expect.same(Left(wire.PreviewRefusal.HeadNotFull), Preview.decoded("abc", 4)))
      .and(expect.same(Left(wire.PreviewRefusal.HeadNotFull), Preview.decoded("a" * 31, 32)))
  }

  pureTest("the preview codec writes the normative fields, and refuses what Preview.of could not build, or a length past 2^53 - 1") {
    val long = Preview.of("x" * 1000)
    val tooLong = BigInt(1) << 53
    expect
      .same(
        Right("""{"head":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx","length":1000}"""),
        Codec.preview.encode(long).flatMap(CanonicalJson.render)
      )
      .and(expect.same((Right(long), Right(long)), roundTrips(Codec.preview, long)))
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.InvalidPreview(wire.PreviewRefusal.HeadNotFull))),
          Codec.preview.decoder.decode(map("head" -> txt("abc"), "length" -> int(4)))
        )
      )
      .and(
        expect.same(
          Left(
            DecodeFailure(
              List(PathSegment.Key(Preview.of("length"))),
              DecodeReason.IntegerRange(false, 54, Some(IntegerBound.of(0)), Some(IntegerBound.of(tooLong - 1)))
            )
          ),
          Codec.preview.decoder.decode(map("head" -> txt("abc"), "length" -> int(tooLong)))
        )
      )
      .and(expect.same("not a preview: headNotFull", DecodeReason.InvalidPreview(wire.PreviewRefusal.HeadNotFull).message))
  }

  pureTest("a choice given a kind it has no alternative of names the kinds it has, the same in every SDK") {
    val pattern = map("kind" -> txt("PatternMismatch"), "pattern" -> CanonicalValue.CBool(true))
    expect
      .same(
        Left(
          DecodeFailure(List(PathSegment.Key(Preview.of("pattern"))), DecodeReason.ExpectedType(Vector(ValueKind.Text), ValueKind.Bool))
        ),
        wire.SchemaReason.codec.decoder.decode(pattern)
      )
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.ExpectedType(Vector(ValueKind.Text), ValueKind.Map))),
          wire.ProfilePattern.codec.decoder.decode(map("a" -> int(1)))
        )
      )
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.ExpectedType(Vector(ValueKind.Map), ValueKind.Text))),
          xyz.kd5ujc.models.refusal_vectors.RefusalMode.codec.decoder.decode(txt("fixed"))
        )
      )
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.UnknownTextAlternative(Preview.of("hex")))),
          wire.ProfilePattern.codec.decoder.decode(txt("hex"))
        )
      )
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.Misuse(wire.CodecMisuse.SchemaNames))),
          Codec.selectAlternative[Int](txt("a"), Nil, Nil)
        )
      )
  }

  pureTest("a choice of nothing names no names, and a family of no kinds has no cases: the same tags in every SDK") {
    val values = List(CanonicalValue.CNull, CanonicalValue.CBool(true), txt("a"), int(1), map("kind" -> txt("A")))
    values.foldLeft(success) { (acc, v) =>
      acc
        .and(
          expect
            .same(Left(DecodeFailure(Nil, DecodeReason.Misuse(wire.CodecMisuse.SchemaNames))), Codec.selectAlternative[Int](v, Nil, Nil))
        )
        .and(
          expect.same(Left(DecodeFailure(Nil, DecodeReason.Misuse(wire.CodecMisuse.SchemaCases))), CanonicalDecoder.family[Int]().decode(v))
        )
    }
  }

  pureTest("a choice's misuse is a decoder's built from it, refused before any value is read, so no empty array hides it") {
    val names = Left(DecodeFailure(Nil, DecodeReason.Misuse(wire.CodecMisuse.SchemaNames)))
    val bounds = Left(DecodeFailure(Nil, DecodeReason.Misuse(wire.CodecMisuse.SchemaSizeBounds)))
    val nothing = Codec.choice[Int](Nil)
    // a misused alternative is the choice's misuse, after its own: a choice of nothing is refused first
    val misusedAlternative = Codec.choice[Int](List((Set("a"), Set("a"), CanonicalDecoder.misused[Int](wire.CodecMisuse.SchemaSizeBounds))))
    val empty = CanonicalValue.array(Vector()).fixture
    expect
      .same(Some(wire.CodecMisuse.SchemaNames), nothing.misuse)
      .and(expect.same(Some(wire.CodecMisuse.SchemaSizeBounds), misusedAlternative.misuse))
      .and(expect.same(names, CanonicalDecoder.vector(0, None)(using nothing).decode(empty)))
      .and(expect.same(bounds, CanonicalDecoder.vector(0, None)(using misusedAlternative).decode(empty)))
      .and(expect.same(bounds, misusedAlternative.decode(map("a" -> int(1)))))
  }

  pureTest("a negative size bound, which no refusal holds, is the codec's misuse, refused before any value is read") {
    import scodec.bits.ByteVector
    val decoded = Left(DecodeFailure(Nil, DecodeReason.Misuse(wire.CodecMisuse.SchemaSizeBounds)))
    val encoded = Left(CanonicalError.TypeMismatch(SchemaReason.Misuse(wire.CodecMisuse.SchemaSizeBounds)))
    val value = CanonicalValue.CNull
    expect
      .same(decoded, Codec.sizedBytes(-1L, None).decoder.decode(value))
      .and(expect.same(decoded, Codec.sizedBytes(0L, Some(-1L)).decoder.decode(value)))
      .and(expect.same(decoded, Codec.sizedText(-1, None).decoder.decode(value)))
      .and(expect.same(decoded, Codec.sizedText(0, Some(-1)).decoder.decode(value)))
      .and(expect.same(decoded, Codec.sizedMatching(TextPattern.Hex, -1, None).decoder.decode(value)))
      .and(expect.same(decoded, Codec.vector(Codec.int, -1, None).decoder.decode(value)))
      .and(expect.same(decoded, Codec.vector(Codec.int, 0, Some(-1)).decoder.decode(value)))
      .and(expect.same(encoded, Codec.sizedBytes(-1L, None).encode(ByteVector.empty)))
      .and(expect.same(encoded, Codec.sizedBytes(0L, Some(-1L)).encode(ByteVector.empty)))
      .and(expect.same(encoded, Codec.sizedText(-1, None).encode("")))
      .and(expect.same(encoded, Codec.sizedText(0, Some(-1)).encode("")))
      .and(expect.same(encoded, Codec.sizedMatching(TextPattern.Hex, -1, None).encode("")))
      .and(expect.same(encoded, Codec.vector(Codec.int, -1, None).encode(Vector.empty)))
      .and(expect.same(encoded, Codec.vector(Codec.int, 0, Some(-1)).encode(Vector.empty)))
      // a bound of 0 is a size: the empty value meets it
      .and(expect.same(Right(CanonicalValue.CBytes(ByteVector.empty)), Codec.sizedBytes(0L, Some(0L)).encode(ByteVector.empty)))
  }

  pureTest("a size bound past the ceiling or below its lower bound is the codec's misuse; 0 and the ceiling are bounds") {
    import scodec.bits.ByteVector
    val ceiling = Cbor.MaxEncodedBytes
    val decoded = Left(DecodeFailure(Nil, DecodeReason.Misuse(wire.CodecMisuse.SchemaSizeBounds)))
    val encoded = Left(CanonicalError.TypeMismatch(SchemaReason.Misuse(wire.CodecMisuse.SchemaSizeBounds)))
    val value = CanonicalValue.CNull
    val misused = List[(Int, Option[Int])](
      (ceiling + 1, None),
      (0, Some(ceiling + 1)),
      (2, Some(1)),
      (ceiling + 1, Some(ceiling)),
      (-2, Some(-1))
    )
    val each = misused.map {
      case (lo, hi) =>
        expect
          .same(decoded, Codec.sizedBytes(lo.toLong, hi.map(_.toLong)).decoder.decode(value))
          .and(expect.same(encoded, Codec.sizedBytes(lo.toLong, hi.map(_.toLong)).encode(ByteVector.empty)))
          .and(expect.same(decoded, Codec.sizedText(lo, hi).decoder.decode(value)))
          .and(expect.same(encoded, Codec.sizedText(lo, hi).encode("")))
          .and(expect.same(decoded, Codec.sizedMatching(TextPattern.Hex, lo, hi).decoder.decode(value)))
          .and(expect.same(encoded, Codec.sizedMatching(TextPattern.Hex, lo, hi).encode("")))
          .and(expect.same(decoded, Codec.vector(Codec.int, lo, hi).decoder.decode(value)))
          .and(expect.same(encoded, Codec.vector(Codec.int, lo, hi).encode(Vector.empty)))
    }
    // a 64-bit bound past the ceiling is the same misuse
    val wide = expect
      .same(decoded, Codec.sizedBytes(Long.MaxValue, None).decoder.decode(value))
      .and(expect.same(decoded, Codec.sizedBytes(0L, Some(ceiling.toLong + 1)).decoder.decode(value)))
    val bounds = expect
      .same(
        Left(DecodeFailure(Nil, DecodeReason.ByteLength(0L, ceiling, Some(ceiling)))),
        Codec.sizedBytes(ceiling.toLong, Some(ceiling.toLong)).decoder.decode(CanonicalValue.CBytes(ByteVector.empty))
      )
      .and(
        expect
          .same(Left(CanonicalError.TypeMismatch(SchemaReason.TextLength(0L, ceiling, None))), Codec.sizedText(ceiling, None).encode(""))
      )
      .and(
        expect.same(
          Left(DecodeFailure(Nil, DecodeReason.ArrayLength(0, 1, Some(ceiling)))),
          Codec.vector(Codec.int, 1, Some(ceiling)).decoder.decode(CanonicalValue.array(Vector.empty).fixture)
        )
      )
    // a codec or decoder built from a misused one is misused as it is, so no empty array or map hides it
    val misusedBytes = Codec.sizedBytes(-1L, None)
    val empty = CanonicalValue.array(Vector.empty).fixture
    val composed = expect
      .same(Some(wire.CodecMisuse.SchemaSizeBounds), misusedBytes.misuse)
      .and(expect.same(encoded, Codec.vector(misusedBytes, 0, None).encode(Vector.empty)))
      .and(expect.same(decoded, Codec.vector(misusedBytes, 0, None).decoder.decode(empty)))
      .and(expect.same(encoded, Codec.textMap(misusedBytes).encode(CanonicalEntries.empty[ByteVector])))
      .and(expect.same(decoded, Codec.textMap(misusedBytes).decoder.decode(CanonicalValue.CNull)))
      .and(expect.same(encoded, misusedBytes.imap(_.size)(ByteVector.fill(_)(0)).encode(0L)))
      .and(expect.same(decoded, CanonicalDecoder.vector(0, None)(using misusedBytes.decoder.map(_.size)).decode(empty)))
      .and(expect.same(None, Codec.vector(Codec.sizedBytes(0L, Some(ceiling.toLong)), 0, Some(ceiling)).misuse))
    // nor a kind the value does not name, an absent field or an unchosen alternative
    val misusedFamily = CanonicalDecoder.family("Other" -> CanonicalDecoder.bytes, "Sized" -> misusedBytes.decoder)
    val atA = Left(DecodeFailure(List(PathSegment.Key(Preview.of("a"))), DecodeReason.Misuse(wire.CodecMisuse.SchemaSizeBounds)))
    val absent = CanonicalDecoder.record(List("a"))(_.optional[ByteVector]("a")(using misusedBytes.decoder))
    val required = CanonicalDecoder.record(List("a"))(_.required[ByteVector]("a")(using misusedBytes.decoder))
    val emptyMap = CanonicalValue.map(Nil).fixture
    val chosen = expect
      .same(Some(wire.CodecMisuse.SchemaSizeBounds), misusedFamily.misuse)
      .and(expect.same(decoded, misusedFamily.decode(CanonicalValue.map(List("kind" -> txt("Other"))).fixture)))
      .and(expect.same(decoded, CanonicalDecoder.vector(0, None)(using misusedFamily).decode(empty)))
      .and(expect.same(Some(wire.CodecMisuse.SchemaCases), CanonicalDecoder.family[ByteVector]().misuse))
      .and(
        expect
          .same(encoded, Codec.run(Codec.Level.Root)(Codec.record(_)(inner => List(Codec.optionalField("a", misusedBytes, None, inner)))))
      )
      .and(expect.same(atA, absent.decode(emptyMap)))
      .and(expect.same(atA, required.decode(emptyMap)))
      .and(
        expect.same(
          decoded,
          Codec.selectAlternative(emptyMap, List((List.empty[String], List.empty[String], misusedBytes.decoder)))
        )
      )
    // nor a reference: found when the codec is first used, built before the reference was followed or after, and a
    // recursive codec's search ends
    val reference = Codec.defer(Codec.sizedBytes(2L, Some(1L)))
    val early = Codec.vector(Codec.defer(misusedBytes), 0, None)
    lazy val tree: Codec[Tree] = Codec.vector(Codec.defer(tree), 0, None).imap(Tree(_))(_.children)
    val leaves = CanonicalValue.array(Vector(empty, empty)).fixture
    val referenced = expect
      .same(Some(wire.CodecMisuse.SchemaSizeBounds), reference.misuse)
      .and(expect.same(encoded, Codec.vector(reference, 0, None).encode(Vector.empty)))
      .and(expect.same(encoded, early.encode(Vector.empty)))
      .and(expect.same(decoded, early.decoder.decode(empty)))
      .and(expect.same(None, tree.misuse))
      .and(expect.same(Right(Tree(Vector(Tree(Vector.empty), Tree(Vector.empty)))), tree.decoder.decode(leaves)))
    // a codec built by hand from a misused decoder refuses on encode too, directly, as a typeclass and through a reference
    val byHand = Codec[ByteVector](b => Right(CanonicalValue.CBytes(b)), CanonicalDecoder.sizedBytes(2L, Some(1L)))
    val handBuilt = expect
      .same(encoded, byHand.encode(ByteVector(1)))
      .and(expect.same(encoded, byHand.canonical.canonical(ByteVector(1))))
      .and(expect.same(encoded, Codec.defer(byHand).encode(ByteVector(1))))
      // and no product element hands out the unchecked encoder
      .and(expect((byHand: Any) match { case _: Product => false; case _ => true }))
    // a long chain of mapped codecs, each link reading the next unchecked, decodes and encodes
    val chain = (1 to 2000).foldLeft(Codec.vector(Codec.bytes, 0, None))((c, _) => c.imap(identity)(identity))
    val chained = expect
      .same(Right(Vector.empty[ByteVector]), chain.decoder.decode(empty))
      .and(expect.same(Right(empty), chain.encode(Vector.empty)))
    each.foldLeft(wide.and(bounds).and(composed).and(chosen).and(referenced).and(handBuilt).and(chained))(_ and _)
  }

  pureTest("a wide end is wider than 128 bits on the wire too") {
    val at128 = map("kind" -> txt("Wide"), "negative" -> CanonicalValue.CBool(false), "bits" -> int(128))
    val at129 = map("kind" -> txt("Wide"), "negative" -> CanonicalValue.CBool(false), "bits" -> int(129))
    expect
      .same(
        Left(
          DecodeFailure(
            List(PathSegment.Key(Preview.of("bits"))),
            DecodeReason.IntegerRange(false, 8, Some(IntegerBound.of(129)), Some(IntegerBound.of(MaxSafe)))
          )
        ),
        wire.IntegerBound.codec.decoder.decode(at128)
      )
      .and(expect.same(Right(wire.IntegerBound.Wide(negative = false, 129L)), wire.IntegerBound.codec.decoder.decode(at129)))
  }

  /** 2^53 - 1: a size bounded by the integer rule is at most this (conformance.md section 6). */
  private val MaxSafe: Long = (1L << 53) - 1

  /** 2^53, one past Number.MAX_SAFE_INTEGER: a TypeScript number holds it, but as it holds 2^53 + 1. */
  private val P: Long = 1L << 53

  /** `a` reads back exactly from its canonical CBOR and JSON. */
  private def holds[A](codec: Codec[A], a: A) = expect.same((Right(a), Right(a)), roundTrips(codec, a))

  pureTest("the integer rule: a 64-bit field holds 2^53 exactly, through CBOR and JSON, in each family that has one") {
    import xyz.kd5ujc.models.{bloom_errors => b, crypto_errors => c, hash_errors => h, jlvm_errors => j}
    import xyz.kd5ujc.models.{proofs_errors => p, store_errors => s}
    val families = Vector(
      holds(wire.BuildError.codec, wire.BuildError.TooManyCopies(BigInt(P), BigInt(P))),
      holds(wire.CanonicalError.codec, wire.CanonicalError.UnexpectedEnd(P)),
      holds(wire.DecodeReason.codec, wire.DecodeReason.ByteLength(P, 0, Some(Cbor.MaxEncodedBytes))),
      holds(wire.SchemaReason.codec, wire.SchemaReason.ArrayLength(P, 0, Some(Cbor.MaxEncodedBytes))),
      holds(h.HashError.codec, h.HashError.InvalidLength(h.HashAlgorithm.Sha256, 32L, P)),
      holds(b.BloomError.codec, b.BloomError.ByteLength(16, P)),
      holds(c.CryptoEncodingReason.codec, c.CryptoEncodingReason.Width(P, P + 1)),
      holds(c.CryptoKeyReason.codec, c.CryptoKeyReason.Eip2333SeedLength(P)),
      holds(c.DerivationReason.codec, c.DerivationReason.SeedLength(P)),
      holds(c.EcrecoverError.codec, c.EcrecoverError.DigestLength(P)),
      holds(c.EcrecoverKeyFault.codec, c.EcrecoverKeyFault.Length(P)),
      holds(c.Groth16MalformedReason.codec, c.Groth16MalformedReason.Width(c.Groth16Subject.Proof, None, P, P)),
      holds(c.GroupDecodeReason.codec, c.GroupDecodeReason.Width(33L, P)),
      holds(c.KesError.codec, c.KesError.PeriodOutOfRange(P, 0L, 64L)),
      holds(c.KesMalformedReason.codec, c.KesMalformedReason.Width(c.KesSubject.Signature, P, P)),
      holds(c.KeyError.codec, c.KeyError.InvalidEntropy(Some(P))),
      holds(c.SigmaError.codec, c.SigmaError.ProofLength(56L, P)),
      holds(c.SigmaPropositionReason.codec, c.SigmaPropositionReason.Threshold(P, 2L)),
      holds(c.SigmaProverError.codec, c.SigmaProverError.InvalidChallengeLength(24L, P)),
      holds(c.VrfError.codec, c.VrfError.Malformed(c.VrfSubject.Proof, 80L, P)),
      holds(c.ZkMalformedReason.codec, c.ZkMalformedReason.PairingInputWidth(P)),
      holds(c.ZkPointReason.codec, c.ZkPointReason.Backend(c.ZkOperation.Pairing, -1, P)),
      holds(p.MerkleError.codec, p.MerkleError.IndexOutOfRange(BigInt(P), BigInt(P))),
      holds(p.PoseidonMerkleError.codec, p.PoseidonMerkleError.DepthMismatch(4L, P)),
      holds(p.TrieEncodingReason.codec, p.TrieEncodingReason.SegmentLength(BigInt(P), P)),
      holds(p.TrieKeyReason.codec, p.TrieKeyReason.FixedLength(2L, P)),
      holds(p.VersionRefusal.codec, p.VersionRefusal.EncodedWidth(8L, P)),
      holds(s.StoreConfigReason.codec, s.StoreConfigReason.BlockCacheBytes(P, P)),
      holds(s.StoreCorruptionReason.codec, s.StoreCorruptionReason.MissingPerfectNode(1L, P)),
      holds(s.StoreEncodingReason.codec, s.StoreEncodingReason.FixedWidth(P, P)),
      holds(s.StoreError.codec, s.StoreError.NotFound(P, Preview.of("00"))),
      holds(j.JlvmCryptoReason.codec, j.JlvmCryptoReason.ByteWidth(j.JlvmRole.Argument, 32L, P))
    )
    expect.same(32, families.size).and(families.reduce(_ and _))
  }

  pureTest("the integer rule: a 64-bit field refuses 2^63 and a bounded size 2^53, typed, both ways, never wrapped") {
    import xyz.kd5ujc.models.{hash_errors => h}
    def range(negative: Boolean, bits: Int, upper: BigInt) =
      DecodeReason.IntegerRange(negative, bits, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(upper)))
    def mismatch(negative: Boolean, bits: Int, upper: BigInt) =
      CanonicalError.TypeMismatch(SchemaReason.IntegerRange(negative, bits, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(upper))))
    val at = (k: String) => List(PathSegment.Key(Preview.of(k)))
    val invalidLength = (expected: BigInt) =>
      map("kind" -> txt("InvalidLength"), "algorithm" -> txt("SHA-256"), "expected" -> int(expected), "actual" -> int(1))
    holds(wire.CanonicalError.codec, wire.CanonicalError.UnexpectedEnd(Long.MaxValue))
      .and(
        expect.same(
          Left(DecodeFailure(at("offset"), range(false, 64, Long.MaxValue))),
          wire.CanonicalError.codec.decoder.decode(map("kind" -> txt("UnexpectedEnd"), "offset" -> int(BigInt(1) << 63)))
        )
      )
      .and(expect.same(Left(mismatch(true, 1, Long.MaxValue)), wire.CanonicalError.codec.encode(wire.CanonicalError.UnexpectedEnd(-1L))))
      .and(holds(h.HashError.codec, h.HashError.InvalidLength(h.HashAlgorithm.Sha256, MaxSafe, 1L)))
      .and(
        expect
          .same(Left(DecodeFailure(at("expected"), range(false, 54, MaxSafe))), h.HashError.codec.decoder.decode(invalidLength(BigInt(P))))
      )
      .and(
        expect.same(Left(mismatch(false, 54, MaxSafe)), h.HashError.codec.encode(h.HashError.InvalidLength(h.HashAlgorithm.Sha256, P, 1L)))
      )
      // an array decoded is held in memory, so its length is bounded; one encoded may hold no memory, so is 64-bit
      .and(
        expect.same(
          Left(DecodeFailure(at("actual"), range(false, 54, MaxSafe))),
          wire.DecodeReason.codec.decoder.decode(map("kind" -> txt("ArrayLength"), "actual" -> int(BigInt(P)), "lower" -> int(0)))
        )
      )
      .and(expect.same(Left(mismatch(false, 54, MaxSafe)), wire.DecodeReason.codec.encode(wire.DecodeReason.ArrayLength(P, 0, None))))
  }

  pureTest("the integer rule: a size bound and a byte limit hold their ceiling and refuse one past it, typed, both ways") {
    def range(bits: Int, upper: BigInt) =
      DecodeReason.IntegerRange(false, bits, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(upper)))
    def mismatch(bits: Int, upper: BigInt) =
      CanonicalError.TypeMismatch(SchemaReason.IntegerRange(false, bits, Some(IntegerBound.of(BigInt(0))), Some(IntegerBound.of(upper))))
    val at = (k: String) => List(PathSegment.Key(Preview.of(k)))
    val encoding = BigInt(Cbor.MaxEncodedBytes)
    val rendering = BigInt(CanonicalJson.MaxRenderBytes)
    val tooLarge = (limit: BigInt) => map("kind" -> txt("TooLarge"), "limit" -> int(limit))
    val byteLength = (lower: BigInt) => map("kind" -> txt("ByteLength"), "actual" -> int(0), "lower" -> int(lower))
    holds(wire.EncodeError.codec, wire.EncodeError.TooLarge(Cbor.MaxEncodedBytes))
      .and(holds(wire.RenderError.codec, wire.RenderError.TooLarge(CanonicalJson.MaxRenderBytes)))
      .and(holds(wire.SchemaReason.codec, wire.SchemaReason.TextLength(0L, Cbor.MaxEncodedBytes, Some(Cbor.MaxEncodedBytes))))
      .and(
        expect.same(Left(DecodeFailure(at("limit"), range(31, encoding))), wire.EncodeError.codec.decoder.decode(tooLarge(encoding + 1)))
      )
      .and(
        expect.same(Left(DecodeFailure(at("limit"), range(29, rendering))), wire.RenderError.codec.decoder.decode(tooLarge(rendering + 1)))
      )
      .and(
        expect.same(Left(DecodeFailure(at("lower"), range(31, encoding))), wire.DecodeReason.codec.decoder.decode(byteLength(encoding + 1)))
      )
      .and(expect.same(Left(mismatch(31, encoding)), wire.EncodeError.codec.encode(wire.EncodeError.TooLarge(Int.MaxValue))))
      .and(
        expect
          .same(Left(mismatch(29, rendering)), wire.RenderError.codec.encode(wire.RenderError.TooLarge(CanonicalJson.MaxRenderBytes + 1)))
      )
  }

  /** A closed native type of the test's own, projected case by case: no case falls into another's projection. */
  private enum Bound {
    case Small(value: BigInt)
    case Huge(negative: Boolean, bits: Long)
  }

  pureTest("a native type projects onto its view through a WireProjection in scope, case by case") {
    given WireProjection[Bound, wire.IntegerBound] = {
      case Bound.Small(value)         => wire.IntegerBound.Exact(value)
      case Bound.Huge(negative, bits) => wire.IntegerBound.Wide(negative, bits)
    }
    val project = WireProjection[Bound, wire.IntegerBound]
    expect
      .same(wire.IntegerBound.Exact(BigInt(7)), project.wire(Bound.Small(BigInt(7))))
      .and(expect.same(wire.IntegerBound.Wide(negative = true, 200L), project.wire(Bound.Huge(negative = true, 200L))))
  }
}
