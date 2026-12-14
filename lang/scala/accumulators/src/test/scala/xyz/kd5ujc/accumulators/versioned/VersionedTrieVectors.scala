package xyz.kd5ujc.accumulators.versioned

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}
import cats.syntax.all._

import xyz.kd5ujc.accumulators.ProofFixture
import xyz.kd5ujc.accumulators.versioned.Harness._
import xyz.kd5ujc.accumulators.versioned.VersionedTrie.Head
import xyz.kd5ujc.core.canonical._
import xyz.kd5ujc.core.hash.{Digest, HashError}
import xyz.kd5ujc.storage.Batch
import xyz.kd5ujc.test.unexpected

import io.circe.Json
import io.circe.syntax._
import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/**
 * Conformance vectors for docs/specs/versioned-trie.md: the roots a sequence of commits produces, the head's top-trie
 * root, each commit's delta, and proofs against the final root with the answers they must give. Built by the store.
 */
object VersionedTrieVectors {

  val path: Path = Paths.get("shared", "vectors", "versioned_trie_v3.json")

  enum Error {
    case Json(cause: io.circe.DecodingFailure)
    case InvalidHex(value: Preview)
    case Canonical(cause: Codec.Refusal)
    case Hash(cause: HashError)
    case Versioned(cause: VersionedTrieError)
    case UnexpectedRefusal(cause: VersionedTrieError)
    case UnexpectedAcceptance
    case UnknownCheck(value: Preview)
    case MissingAt
    case Budget(cause: SnapshotBudget.OutOfRange)
  }

  /** A budget row's outcome: every chunk read and both roots rebuilt, or the first chunk over the budget. */
  enum BudgetOutcome {
    case Accepted
    case OverBudget(chunk: Int, error: VersionedTrieError.TooLarge, reached: Long)
  }

  /** Hex text as bytes, or the typed refusal holding a preview of it. */
  def unhex(text: String): Either[Error, ByteVector] = ByteVector.fromHex(text).toRight(Error.InvalidHex(Preview.of(text)))

  /** A budget outcome as a row records it (versioned-trie-vectors.cddl `vt-budget-outcome`). */
  def budgetWire(o: BudgetOutcome): xyz.kd5ujc.models.versioned_trie_vectors.VtBudgetOutcome =
    o match {
      case BudgetOutcome.Accepted => xyz.kd5ujc.models.versioned_trie_vectors.VtBudgetOutcome.Accepted
      case BudgetOutcome.OverBudget(chunk, error, reached) =>
        xyz.kd5ujc.models.versioned_trie_vectors.VtOverBudget(
          BigInt(chunk),
          summon[WireProjection[VersionedTrieError, xyz.kd5ujc.models.proofs_errors.VersionedTrieError]].wire(error),
          BigInt(reached)
        )
    }

  final case class Failure(error: Error) extends RuntimeException(error.toString)

  private def hex(b:      ByteVector): Json = b.toHex.asJson
  private def cbor(v:     CanonicalValue): Json = hex(xyz.kd5ujc.core.canonical.CanonicalGens.encoded(v))
  private def orDie[A](e: Either[VersionedTrieError, A]): IO[A] = e.leftMap(err => Failure(Error.Versioned(err))).liftTo[IO]

  val commits: List[(Long, Batch[StateKey, CanonicalValue])] = List(
    1L -> (Batch.put(key("fiber/1"), int(1)) ++ Batch.put(key("fiber/2"), text("x")) ++ Batch.put(key("fiberx/1"), int(9)) ++
    Batch.put(key("oracle/a/b"), CanonicalValue.bytes(ByteVector(0x61, 0x61)))),
    2L -> (Batch.put(key("fiber/1"), int(2)) ++ Batch.delete(key("fiberx/1")) ++ Batch
      .put(key("meta"), get(CanonicalValue.map(List("k" -> int(1)))))),
    255L -> Batch.put(key("fiber/3"), get(CanonicalValue.array(Vector(int(1), CanonicalValue.CNull)))),
    256L -> Batch.delete(key("fiber/2")),
    300L -> Batch.put(key("oracle/a/b"), text("a"))
  )

  private def headJson(h: Head[Long, H]): IO[Json] =
    (
      orDie(VersionedTrie.root(h)),
      orDie(VersionedTrieWire.head(h)).flatMap(
        xyz.kd5ujc.models.versioned_trie.VersionedTrieHead.codec.encode(_).leftMap(e => Failure(Error.Canonical(e))).liftTo[IO]
      )
    ).mapN { (root, wire) =>
      Json.obj(
        "version"     -> h.version.asJson,
        "vkey"        -> hex(vk(h.version)),
        "stateRoot"   -> hex(h.stateRoot.bytes),
        "historyRoot" -> hex(h.historyRoot.bytes),
        "cbor"        -> cbor(wire),
        "root"        -> hex(root.bytes)
      )
    }

  /**
   * The default version key at its edges: `key` is `int_to_bytes [version, 8]` (a JLVM program builds those bytes for
   * any version below 2^64), and `outcome` is the key's decoding: `"accepted"` (and the version encodes to the key), or
   * the whole refusal. It stops at 2^63 - 1 (section 2); a version past it is no `Long`, so the reference never encodes
   * one.
   */
  val versionKeyCases: List[BigInt] =
    List(
      BigInt(0),
      BigInt(1),
      BigInt(255),
      BigInt(256),
      BigInt(2).pow(32),
      BigInt(Long.MaxValue),
      BigInt(2).pow(63),
      BigInt(2).pow(63) + 1,
      BigInt(2).pow(64) - 1
    )

  private def versionKeyCase(v: BigInt): Json = {
    val key = ByteVector.view(v.toByteArray).takeRight(8).padLeft(8)
    val decoded = VersionKey.long.decode(key)
    val encoded = Option.when(v.isValidLong)(VersionKey.long.encode(v.toLong))
    require(encoded.forall(_.isRight == decoded.isRight), s"version $v: decoding and encoding disagree")
    require(decoded.forall(d => BigInt(d) == v) && encoded.forall(_.forall(_ == key)), s"version $v: the key does not round-trip")
    val outcome = decoded.fold(ProofFixture.wireJson(_), _ => "accepted".asJson)
    encoded match {
      case Some(result) => require(result.swap.toOption.map(_.kind) == decoded.swap.toOption.map(_.kind), s"version $v: the kinds differ")
      case None =>
        require(
          decoded == Left(VersionedTrieError.InvalidVersion(VersionRefusal.EncodedRange(key, Long.MaxValue))),
          s"version $v: exceeds Long"
        )
    }
    Json.obj("version" -> v.asJson, "key" -> hex(key), "outcome" -> outcome)
  }

  private def entry(k: StateKey, v: CanonicalValue): Json = Json.obj("key" -> k.value.asJson, "value" -> cbor(v))

  private def claim(k: StateKey, v: Option[CanonicalValue]): Json =
    Json.obj("key" -> k.value.asJson).deepMerge(v.fold(Json.obj())(x => Json.obj("value" -> cbor(x))))

  private def answer(a: Option[(Long, xyz.kd5ujc.core.hash.Digest[H])]): Json =
    a.fold(Json.obj()) { case (v, s) => Json.obj("version" -> v.asJson, "stateRoot" -> hex(s.bytes)) }

  private def proofJson(name: String, kind: String, at: Option[Long], p: VersionedTrieProof[Long, H], extra: Json): IO[Json] =
    orDie(VersionedTrieWire.encodeProof(p)).map { w =>
      Json
        .obj("name" -> name.asJson, "kind" -> kind.asJson, "cbor" -> cbor(w))
        .deepMerge(at.fold(Json.obj())(u => Json.obj("at" -> u.asJson)))
        .deepMerge(extra)
    }

  /** The `.regexp` of `state-key` in shared/schemas/versioned-trie.cddl: the grammar without its length limits. */
  val StateKeyPattern: String = "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*"

  /** The `.size` of `state-key` in shared/schemas/versioned-trie.cddl, in UTF-8 bytes: checked before the pattern. */
  val StateKeySize: (Int, Int) = (1, StateKey.MaxLength)

  /**
   * Candidate state keys: whether the schema's `state-key` (its size, then its pattern) accepts each, and whether
   * StateKey (with the segment limits too) accepts it.
   */
  val stateKeyCases: List[String] = List(
    "a",
    "0",
    "fiber/1",
    "oracle/a/b",
    "a.b_c-d/0.9",
    "x" * 64,
    "x" * 65,
    List.fill(16)("a").mkString("/"),
    List.fill(17)("a").mkString("/"),
    List("x" * 64, "x" * 64, "x" * 64, "x" * 61).mkString("/"),
    List("x" * 64, "x" * 64, "x" * 64, "x" * 62).mkString("/"),
    "",
    "/",
    "a/",
    "/a",
    "a//b",
    "A",
    "a/B",
    ".a",
    "-a",
    "_a",
    "a/.b",
    "a b",
    "\u00e9",
    "a\n",
    // refusal order (section 2): the length in UTF-8 bytes (129 two-byte characters are 258), the segment count before
    // any segment, then each segment in order, its grammar before its length
    "\u00e9" * 129,
    "\u00e9" * 128,
    // 257 bytes of 129 segments, the last breaking the pattern at its end: the schema's size first, and StateKey's length
    "a/" * 128 + "A",
    "A/" * 16 + "a",
    "\u00e9" * 40,
    "A" + "x" * 70,
    "x" * 70 + "/A",
    "a/" + "x" * 65,
    "a/b/C/" + "x" * 65
  )

  /** Trie-key bytes read as state keys: the length before UTF-8, UTF-8 before the grammar. */
  val stateKeyBytesCases: List[ByteVector] = List(
    ByteVector("fiber/1".getBytes(UTF_8)),
    ByteVector(0xff),
    ByteVector(0xc3, 0xa9),
    ByteVector(0xed, 0xa0, 0x80),
    ByteVector.fill(256)(0x61),
    ByteVector(List("x" * 64, "x" * 64, "x" * 64, "x" * 61).mkString("/").getBytes(UTF_8)),
    ByteVector.fill(257)(0x61),
    ByteVector.fill(257)(0xff)
  )

  /** Candidate namespaces: a key that leaves room for one more segment. */
  val namespaceCases: List[String] = List(
    "fiber",
    List.fill(15)("a").mkString("/"),
    List.fill(16)("a").mkString("/"),
    List("x" * 64, "x" * 64, "x" * 64, "x" * 59).mkString("/"),
    List("x" * 64, "x" * 64, "x" * 64, "x" * 60).mkString("/"),
    List("x" * 64, "x" * 64, "x" * 64, "x" * 61).mkString("/"),
    "",
    "Fiber"
  )

  def schemaOutcome(k: String): Either[Codec.Refusal, Unit] =
    xyz.kd5ujc.models.versioned_trie.StateKey.codec.encode(k).void

  /** A codec refusal as a row holds it: its wire view's canonical encoding, the whole error (conformance.md section 2). */
  private def typedError(e: Codec.Refusal): Json = e match {
    case c: CanonicalError =>
      xyz.kd5ujc.models.codec_errors.CanonicalError.codec
        .encode(CanonicalWire.canonicalError.wire(c))
        .fold(
          refused => unexpected(refused, s"the encoding of $c"),
          errorJson
        )
    // a state key is far lighter than the encoding budget
    case t: Cbor.TooLarge => unexpected(t, "a state key's encoding")
  }

  /** A canonical value of an error family as JSON: a map's members in code-point order of their names. */
  private def errorJson(v: CanonicalValue): Json = v match {
    case CanonicalValue.CNull      => Json.Null
    case CanonicalValue.CBool(b)   => b.asJson
    case CanonicalValue.CInt(i)    => i.asJson
    case t: CanonicalValue.CText   => t.value.asJson
    case CanonicalValue.CArray(xs) => Json.fromValues(xs.map(errorJson))
    case CanonicalValue.CMap(fields) =>
      Json.fromFields(fields.toVector.sortBy(_._1)(using CodePointOrder).map { case (k, x) => k -> errorJson(x) })
    case other => unexpected(other, "a value an error family holds")
  }

  /** A state-key outcome: "accepted", or the whole refusal (conformance.md \u00a72). */
  def keyOutcome(r: Either[StateKeyError, ?]): Json =
    r.fold(e => Json.obj("error" -> ProofFixture.canonicalJson(e)), _ => "accepted".asJson)

  private def stateKeyCase(k: String): Json =
    Json.obj(
      "key"     -> k.asJson,
      "schema"  -> schemaOutcome(k).fold(e => Json.obj("error" -> typedError(e)), _ => "accepted".asJson),
      "outcome" -> keyOutcome(StateKey.parse(k))
    )

  // ---------------------------------------------------------------------------------------------------- version errors

  /**
   * The widths of `versionErrors`: the default key's 8 bytes, a wide bytes key, and the widest, `KeyMode.MaxFixedBytes`
   * (1024). A version's key is never truncated in a refusal, at any of them.
   */
  val versionErrorWidths: List[Int] = List(8, 32, xyz.kd5ujc.accumulators.trie.KeyMode.MaxFixedBytes)

  /** The version key of `width`: the default key at 8 bytes, the bytes key at any other width. */
  private def withKey[A](width: Int)(long: VersionKey[Long] => A, bytes: VersionKey[ByteVector] => A): Either[VersionedTrieError, A] =
    if (width == VersionKey.long.width) long(VersionKey.long).asRight else VersionKey.bytes(width).map(bytes)

  /**
   * Three versions `a < b < c` of `width` bytes whose keys differ in their first byte and repeat a pattern to the last,
   * so a truncated key could not pass for the full one: a and c are committed, b never is.
   */
  private def versionKeys(width: Int): (ByteVector, ByteVector, ByteVector) = {
    val tail = ByteVector((1 until width).map(i => (0x30 + i % 0x4f).toByte)*)
    (ByteVector(0x01) ++ tail, ByteVector(0x02) ++ tail, ByteVector(0x03) ++ tail)
  }

  /**
   * The cases of one width, from a store of that width with versions a and c committed. Under the bytes key a third
   * case asks for a version one byte short against the root of the first commit: the version, a caller's argument, is
   * refused before the proof is bound (conformance.md section 5, stage 1), where binding would refuse the root.
   */
  private def versionErrorCases[V](width: Int, of: ByteVector => Either[VersionedTrieError, V])(implicit V: VersionKey[V]): IO[List[Json]] =
    attempt { implicit h =>
      val (ka, kb, kc) = versionKeys(width)
      for {
        a     <- orDie(of(ka))
        b     <- orDie(of(kb))
        c     <- orDie(of(kc))
        raw   <- xyz.kd5ujc.storage.RawStore.inMemory[IO]
        store <- VersionedTrieStore.make[IO, V, H](raw, "w")
        heads <- List(a -> Batch.put(key("w/1"), int(1)), c -> Batch.put(key("w/1"), int(2)))
          .foldLeftM((Option.empty[V], List.empty[Head[V, H]])) {
            case ((prev, acc), (v, bt)) =>
              store.commit(prev, v, bt).map(hd => (Some(v), acc :+ hd))
          }
          .map(_._2)
        root <- orDie(VersionedTrie.root(heads.last))
        // the first commit's root: a well-formed proof of the last head does not bind to it
        firstRoot <- orDie(VersionedTrie.root(heads.head))
        da        <- store.delta(a).flatMap(d => orDie(VersionedTrieWire.encodeDelta(d)))
        dc        <- store.delta(c).flatMap(d => orDie(VersionedTrieWire.encodeDelta(d)))
        // version a again, chaining from c: below the replica's head
        back <- orDie(VersionedTrieWire.encodeDelta(Delta[V, H](Some(heads.last), heads.head, Nil, Nil)))
        pb   <- store.proveVersion(b).flatMap(p => orDie(VersionedTrieWire.encodeProof(p)))
      } yield
        List(
          Json.obj(
            "name"   -> s"replica: version a after c, width $width".asJson,
            "width"  -> width.asJson,
            "check"  -> "replica".asJson,
            "deltas" -> List(cbor(da), cbor(dc), cbor(back)).asJson
          ),
          Json.obj(
            "name"  -> s"historical: version b was never committed, width $width".asJson,
            "width" -> width.asJson,
            "check" -> "historical".asJson,
            "root"  -> hex(root.bytes),
            "proof" -> cbor(pb),
            "at"    -> hex(kb)
          )
        ) ++ Option
          .when(width != VersionKey.long.width)(
            Json.obj(
              "name"  -> s"historical precedence: a version one byte short, against another root: the version first, width $width".asJson,
              "width" -> width.asJson,
              "check" -> "historical".asJson,
              "root"  -> hex(firstRoot.bytes),
              "proof" -> cbor(pb),
              "at"    -> hex(kb.dropRight(1))
            )
          )
          .toList
    }.flatMap(_.leftMap(e => Failure(Error.Versioned(e))).liftTo[IO])

  /** A version error's outcome as the schema's `vt-version-error`: the whole refusal, the keys it names in full. */
  def versionErrorJson(e: VersionedTrieError): Either[Error, Json] = e match {
    case VersionedTrieError.VersionNotIncreasing(_, _) | VersionedTrieError.UnknownVersion(_) | VersionedTrieError.InvalidVersion(_) =>
      ProofFixture.wireJson(e).asRight
    case other => Error.UnexpectedRefusal(other).asLeft
  }

  /**
   * A case's refusal under key `V`: `asked` reads "at" as the version asked (the default key decodes it; the bytes key's
   * version is "at" itself, so one of another width reaches the verifier).
   */
  private def runVersionError[V](c: io.circe.ACursor, asked: ByteVector => Either[VersionedTrieError, V])(
    implicit V: VersionKey[V]
  ): Either[Error, VersionedTrieError] = {
    def hex(text:   String): Either[Error, ByteVector] = unhex(text)
    def bytes(name: String): Either[Error, ByteVector] = c.get[String](name).leftMap(Error.Json(_)).flatMap(hex)
    def value(b:    ByteVector): Either[Error, CanonicalValue] = Cbor.decode(b).leftMap(Error.Canonical(_))
    c.get[String]("check").leftMap(Error.Json(_)).flatMap {
      case "replica" =>
        c.get[List[String]]("deltas")
          .leftMap(Error.Json(_))
          .flatMap(_.traverse(d => hex(d).flatMap(value)))
          .map { ds =>
            Replica
              .empty[V, H]
              .flatMap(r0 => ds.foldLeftM(r0)((r, d) => VersionedTrieWire.decodeDelta[V, H](d).flatMap(Replica.applyDelta(r, _))))
          }
          .flatMap(_.swap.leftMap(_ => Error.UnexpectedAcceptance))
      case "historical" =>
        (bytes("root").flatMap(Digest.fromBytes[H](_).leftMap(Error.Hash(_))), bytes("proof").flatMap(value), bytes("at")).tupled.flatMap {
          case (root, proof, at) =>
            (VersionedTrieWire.decodeProof[V, H](proof), asked(at)).tupled.flatMap {
              case (pr, u) => VersionedTrieVerifier.verifyHistoricalKey(root, pr, u)
            }.swap.leftMap(_ => Error.UnexpectedAcceptance)
        }
      case other => Error.UnknownCheck(Preview.of(other)).asLeft
    }
  }

  /** A `versionErrors` case's outcome, read from its JSON as an SDK loader reads it. */
  def versionErrorOutcome(c: io.circe.ACursor): Either[Error, Json] =
    c.get[Int]("width")
      .leftMap(Error.Json(_))
      .flatMap(w =>
        withKey(w)(implicit k => runVersionError[Long](c, k.decode), implicit k => runVersionError[ByteVector](c, _.asRight))
          .leftMap(
            Error.Versioned(_)
          )
          .flatten
      )
      .flatMap(versionErrorJson)

  def versionErrors: IO[List[Json]] =
    versionErrorWidths
      .flatTraverse(w =>
        withKey(w)(k => versionErrorCases[Long](w, k.decode)(using k), k => versionErrorCases[ByteVector](w, k.decode)(using k))
          .leftMap(e => Failure(Error.Versioned(e)))
          .liftTo[IO]
          .flatten
      )
      .flatMap(
        _.traverse(j => versionErrorOutcome(j.hcursor).map(o => j.deepMerge(Json.obj("outcome" -> o))).leftMap(Failure(_)).liftTo[IO])
      )

  /**
   * A budget row's outcome (versioned-trie.md §7): the chunks read in order against `trusted` within `budget`, then
   * finished. "accepted" when every chunk is read and both roots rebuild; otherwise the first refused chunk's index, its
   * whole refusal and the total it would reach. Any refusal but a budget's is the generator's own failure.
   */
  def budgetOutcome(trusted: Head[Long, H], chunks: List[SnapshotChunk[Long, H]], budget: SnapshotBudget): Either[Error, BudgetOutcome] = {
    @scala.annotation.tailrec
    def read(
      reader: SnapshotReader[Long, H],
      rest:   List[(SnapshotChunk[Long, H], Int)]
    ): Either[(Int, VersionedTrieError), SnapshotReader[Long, H]] =
      rest match {
        case (c, i) :: more =>
          reader.feed(c) match {
            case Right(next) => read(next, more)
            case Left(e)     => (i, e).asLeft
          }
        case Nil => reader.asRight
      }
    read(SnapshotReader.start(trusted, budget), chunks.zipWithIndex) match {
      case Left((i, e @ VersionedTrieError.TooLarge(LimitSubject.SnapshotTotal(_, reached), _))) =>
        BudgetOutcome.OverBudget(i, e, reached).asRight
      case Left((_, other)) => Error.UnexpectedRefusal(other).asLeft
      case Right(reader)    => reader.finish.bimap(Error.UnexpectedRefusal(_), _ => BudgetOutcome.Accepted)
    }
  }

  /** A budget outcome as the file writes it: "accepted", or the refused chunk, its refusal whole and the total reached. */
  private def budgetJson(o: BudgetOutcome): Json =
    o match {
      case BudgetOutcome.Accepted => "accepted".asJson
      case BudgetOutcome.OverBudget(chunk, error, reached) =>
        Json.obj("chunk" -> chunk.asJson, "error" -> ProofFixture.wireJson(error: VersionedTrieError), "reached" -> reached.asJson)
    }

  /**
   * The snapshot's budget rows: each limit at the snapshot's total less one, at it and past it; a zero budget; both
   * limits short at once (the item total is checked first); and each limit run out at an earlier chunk. A state entry
   * counts its key's and its value's canonical CBOR's lengths, a history entry its version key's and its state root's.
   */
  private def budgetRows(trusted: Head[Long, H], chunks: List[SnapshotChunk[Long, H]]): Either[Error, List[Json]] = {
    val charges = chunks.map {
      case SnapshotChunk.Top(_) => (0L, 0L)
      case SnapshotChunk.State(es) =>
        (es.size.toLong, es.foldLeft(0L) { case (n, (k, v)) => n + k.bytes.size + VersionedTrie.valueBytes(v) })
      case SnapshotChunk.History(vs) => (vs.size.toLong, vs.foldLeft(0L) { case (n, (u, s)) => n + vk(u).size + s.bytes.size })
    }
    // the totals after each chunk
    val totals = charges.scanLeft((0L, 0L)) { case ((i, b), (ci, cb)) => (i + ci, b + cb) }.tail
    val (items, bytes) = totals.last
    // the first state chunk's totals, and the second's
    val (firstItems, firstBytes) = totals(1)
    val rows = List(
      ("items and bytes at the snapshot's totals", items, bytes),
      ("items one under the snapshot's total", items - 1, bytes),
      ("items one over the snapshot's total", items + 1, bytes),
      ("bytes one under the snapshot's total", items, bytes - 1),
      ("bytes one over the snapshot's total", items, bytes + 1),
      ("items and bytes each one under: the items first", items - 1, bytes - 1),
      ("a zero budget: the first state chunk's items first", 0L, 0L),
      ("bytes up to the first state chunk: the second is refused", items, firstBytes),
      ("items up to the state: the first history chunk is refused", totals(2)._1, bytes),
      ("items up to the first state chunk, and bytes one under: the second state chunk's items", firstItems, bytes - 1),
      ("the largest budget, 2^53 - 1 of each", SnapshotBudget.MaxLimit, SnapshotBudget.MaxLimit)
    )
    rows.traverse {
      case (name, i, b) =>
        SnapshotBudget
          .of(i, b)
          .leftMap(Error.Budget(_))
          .flatMap(budgetOutcome(trusted, chunks, _))
          .map(o => Json.obj("name" -> name.asJson, "items" -> i.asJson, "bytes" -> b.asJson, "outcome" -> budgetJson(o)))
    }
  }

  def build: IO[Json] =
    versionErrors.flatMap { versionErrorRows =>
      attempt { implicit h =>
        for {
          s <- fresh
          store = s._2
          heads <- commitAll(store, commits)
          root  <- orDie(VersionedTrie.root(heads.last))
          commitJson <- commits.zip(heads).traverse {
            case ((v, b), hd) =>
              (orDie(VersionedTrie.root(hd)), store.delta(v).flatMap(d => orDie(VersionedTrieWire.encodeDelta(d)))).mapN { (r, d) =>
                Json.obj(
                  "version"     -> v.asJson,
                  "upserts"     -> b.last.collect { case (k, Some(x)) => entry(k, x) }.asJson,
                  "removes"     -> b.last.collect { case (k, None) => k.value.asJson }.asJson,
                  "stateRoot"   -> hex(hd.stateRoot.bytes),
                  "historyRoot" -> hex(hd.historyRoot.bytes),
                  "root"        -> hex(r.bytes),
                  "delta"       -> cbor(d)
                )
              }
          }
          current <- store.proveState(StateQuery.keys(key("fiber/1"), key("fiber/2"), key("oracle/a/b"), key("nope")))
          currentJ <- proofJson(
            "current-keys",
            "state",
            None,
            current,
            Json.obj(
              "claims" -> List(
                claim(key("fiber/1"), Some(int(2))),
                claim(key("fiber/2"), None),
                claim(key("oracle/a/b"), Some(text("a"))),
                claim(key("nope"), None)
              ).asJson
            )
          )
          nsProof <- store.proveState(StateQuery.namespaces(ns("fiber"), ns("absent")))
          nsJ <- proofJson(
            "namespace-fiber",
            "state",
            None,
            nsProof,
            Json.obj(
              "listings" -> List(
                Json.obj(
                  "namespace" -> "fiber".asJson,
                  "entries" -> List(
                    entry(key("fiber/1"), int(2)),
                    entry(key("fiber/3"), get(CanonicalValue.array(Vector(int(1), CanonicalValue.CNull))))
                  ).asJson
                ),
                Json.obj("namespace" -> "absent".asJson, "entries" -> List.empty[Json].asJson)
              ).asJson
            )
          )
          past <- store.proveState(StateQuery.keys(key("fiber/2"), key("oracle/a/b"), key("meta")), Some(1L))
          pastJ <- proofJson(
            "key-at-version-1",
            "historical",
            Some(1L),
            past,
            Json.obj(
              "claims" -> List(
                claim(key("fiber/2"), Some(text("x"))),
                claim(key("oracle/a/b"), Some(CanonicalValue.bytes(ByteVector(0x61, 0x61)))),
                claim(key("meta"), None)
              ).asJson
            )
          )
          v255   <- store.proveVersion(255L)
          v255J  <- proofJson("version-255", "version", Some(255L), v255, Json.obj("answer" -> answer(Some(255L -> heads(2).stateRoot))))
          v3     <- store.proveVersion(3L)
          v3J    <- proofJson("version-3-never-committed", "version", Some(3L), v3, Json.obj("answer" -> answer(None)))
          as299  <- store.proveAsOf(299L)
          as299J <- proofJson("as-of-299", "asOf", Some(299L), as299, Json.obj("answer" -> answer(Some(256L -> heads(3).stateRoot))))
          as0    <- store.proveAsOf(0L)
          as0J   <- proofJson("as-of-0-none", "asOf", Some(0L), as0, Json.obj("answer" -> answer(None)))
          hp     <- store.proveHead
          hpJ    <- proofJson("head", "head", None, hp, Json.obj())
          vs     <- store.proveVersions(2L, Some(300L))
          vsJ <- proofJson(
            "versions-2-until-300",
            "versions",
            Some(2L),
            vs,
            Json.obj(
              "until" -> 300L.asJson,
              "versions" -> List(2L -> heads(1), 255L -> heads(2), 256L -> heads(3)).map {
                case (v, hd) => answer(Some(v -> hd.stateRoot))
              }.asJson
            )
          )
          vt <- store.proveVersions(256L, None)
          vtJ <- proofJson(
            "versions-from-256",
            "versions",
            Some(256L),
            vt,
            Json.obj("versions" -> List(256L -> heads(3), 300L -> heads(4)).map { case (v, hd) => answer(Some(v -> hd.stateRoot)) }.asJson)
          )
          kat    <- headJson(heads.last)
          chunks <- store.snapshot(2).compile.toList
          wire   <- orDie(chunks.traverse(VersionedTrieWire.encodeChunk[Long, H]))
          // read back from the wire, as every SDK's loader reads them
          read    <- orDie(wire.traverse(VersionedTrieWire.decodeChunk[Long, H](_)))
          budgets <- budgetRows(heads.last, read).leftMap(Failure(_)).liftTo[IO]
        } yield
          Json.obj(
            "spec"           -> "docs/specs/versioned-trie.md".asJson,
            "version"        -> 3.asJson,
            "hash"           -> "SHA-256".asJson,
            "width"          -> VersionKey.long.width.asJson,
            "emptyStateRoot" -> hex(T.empty.bytes),
            "head"           -> kat,
            "commits"        -> commitJson.asJson,
            "root"           -> hex(root.bytes),
            "proofs"         -> List(currentJ, nsJ, pastJ, v255J, v3J, as299J, as0J, hpJ, vsJ, vtJ).asJson,
            "snapshot"       -> Json.obj("chunkEntries" -> 2.asJson, "chunks" -> wire.map(hex).asJson, "budgets" -> budgets.asJson),
            "stateKeys"      -> stateKeyCases.map(stateKeyCase).asJson,
            "stateKeyBytes" -> stateKeyBytesCases
              .map(b => Json.obj("bytes" -> hex(b), "outcome" -> keyOutcome(StateKey.fromBytes(b))))
              .asJson,
            "namespaces" -> namespaceCases
              .map(n => Json.obj("namespace" -> n.asJson, "outcome" -> keyOutcome(StateNamespace.parse(n))))
              .asJson,
            "versionKeys"   -> versionKeyCases.map(versionKeyCase).asJson,
            "versionErrors" -> versionErrorRows.asJson
          )
      }.flatMap(_.leftMap(e => Failure(Error.Versioned(e))).liftTo[IO])
    }

  def render: IO[String] = build.map(_.spaces2 + "\n")
}

object VersionedTrieVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    VersionedTrieVectors.render.flatMap(r => IO(Files.write(VersionedTrieVectors.path, r.getBytes(UTF_8)))).as(ExitCode.Success)
}

object VersionedTrieVectorsSuite extends SimpleIOSuite {

  /** The schema's `state-key` as written, on these short keys: its size in UTF-8 bytes, then `java.util.regex`. */
  private def schemaAccepts(k: String): Boolean = {
    val n = k.getBytes(UTF_8).length
    n >= VersionedTrieVectors.StateKeySize._1 && n <= VersionedTrieVectors.StateKeySize._2 && k.matches(
      VersionedTrieVectors.StateKeyPattern
    )
  }

  pureTest("the schema's state key is the grammar of StateKey with its length, without its segment limits") {
    val schemaOnly = VersionedTrieVectors.stateKeyCases.filter(k => schemaAccepts(k) && StateKey.parse(k).isLeft)
    VersionedTrieVectors.stateKeyCases.map { k =>
      expect(StateKey.parse(k).isLeft || schemaAccepts(k), s"$k is a StateKey but fails the schema")
    }.reduce(_ and _)
      .and(
        expect(
          schemaOnly.forall(k =>
            k.split("/", -1).length > StateKey.MaxSegments || k.split("/", -1).exists(_.length > StateKey.MaxSegmentLength)
          ),
          s"keys the schema accepts and StateKey rejects break only a segment limit: $schemaOnly"
        )
      )
      .and(expect.same(List("x" * 65, List.fill(17)("a").mkString("/"), "a/" + "x" * 65), schemaOnly))
  }

  pureTest("the generated state-key codec refuses a key outside its size by its length, before the pattern, and the rest whole") {
    val cases = VersionedTrieVectors.stateKeyCases
    val (lo, hi) = VersionedTrieVectors.StateKeySize
    def size(k: String) = k.getBytes(UTF_8).length
    val bySize = cases.filter(k => size(k) < lo || size(k) > hi)
    val byPattern = cases.filter(k => !bySize.contains(k) && !k.matches(VersionedTrieVectors.StateKeyPattern))
    cases.foldLeft(
      expect
        .same((34, 4, 19), (cases.size, bySize.size, byPattern.size))
        .and(
          expect.same(
            List("", "\u00e9" * 129, "a/" * 128 + "A", List("x" * 64, "x" * 64, "x" * 64, "x" * 62).mkString("/")).sorted,
            bySize.sorted
          )
        )
    ) { (acc, k) =>
      val expected =
        if (bySize.contains(k)) Left(CanonicalError.TypeMismatch(SchemaReason.TextLength(size(k).toLong, lo, Some(hi))))
        else if (byPattern.contains(k)) Left(CanonicalError.TypeMismatch(SchemaReason.PatternMismatch(TextPattern.StateKey, Preview.of(k))))
        else Right(())
      acc.and(expect.same(k -> expected, k -> VersionedTrieVectors.schemaOutcome(k)))
    }
  }

  pureTest("version-error fixtures retain exact input failures and distinguish unexpected acceptance") {
    import VersionedTrieVectors.{Error, versionErrorJson, versionErrorOutcome}
    def row(fields: (String, Json)*): io.circe.HCursor = Json.obj(("width" -> 8.asJson) +: fields*).hcursor
    expect
      .same(Left(Error.UnknownCheck(Preview.of("other"))), versionErrorOutcome(row("check" -> "other".asJson)))
      .and(
        expect.same(
          Left(Error.UnexpectedAcceptance),
          versionErrorOutcome(row("check" -> "replica".asJson, "deltas" -> List.empty[Json].asJson))
        )
      )
      .and(
        expect.same(
          Left(Error.InvalidHex(Preview.of("zz"))),
          versionErrorOutcome(row("check" -> "replica".asJson, "deltas" -> List("zz").asJson))
        )
      )
      .and(expect.same(Left(Error.UnexpectedRefusal(VersionedTrieError.Empty)), versionErrorJson(VersionedTrieError.Empty)))
  }

  test("every version error names its versions by their full keys: 2w hex characters, at every width") {
    IO(new String(Files.readAllBytes(VersionedTrieVectors.path), UTF_8)).map { text =>
      val rows = get(get(io.circe.parser.parse(text)).hcursor.downField("versionErrors").as[List[Json]])
      val widths = rows.flatMap(_.hcursor.get[Int]("width").toOption).toSet
      rows.foldMap { r =>
        val c = r.hcursor
        val w = get(c.get[Int]("width"))
        val keys = List("head", "next", "version").flatMap(k => c.downField("outcome").get[String](k).toOption)
        val named = c.downField("outcome").get[String]("kind").toOption.contains("InvalidVersion") || keys.nonEmpty
        expect
          .same(Right(get(c.downField("outcome").as[Json])), VersionedTrieVectors.versionErrorOutcome(c))
          .and(expect(named && keys.forall(k => k.length == 2 * w && k.matches("([0-9a-f]{2})*")), s"keys of $w bytes in full: $keys"))
      }.and(expect.same(Set(8, 32, 1024), widths))
        .and(expect.same(8, rows.size))
        .and(
          expect.same(
            List("InvalidVersion", "UnknownVersion", "VersionNotIncreasing"),
            rows.flatMap(_.hcursor.downField("outcome").get[String]("kind").toOption).distinct.sorted
          )
        )
        .and(
          // the version asked is refused before the proof is bound: a version one byte short, never the root's mismatch
          expect.same(
            List(32, 1024).map(w =>
              Json.obj(
                "kind"   -> "InvalidVersion".asJson,
                "reason" -> Json.obj("kind" -> "EncodedWidth".asJson, "expected" -> w.asJson, "actual" -> (w - 1).asJson)
              )
            ),
            rows
              .filter(_.hcursor.downField("outcome").get[String]("kind").toOption.contains("InvalidVersion"))
              .map(r => get(r.hcursor.downField("outcome").as[Json]))
          )
        )
    }
  }

  test("committed versioned-trie vectors match the reference implementation") {
    (IO(new String(Files.readAllBytes(VersionedTrieVectors.path), UTF_8)), VersionedTrieVectors.render).mapN { (committed, rendered) =>
      expect(
        committed == rendered,
        s"${VersionedTrieVectors.path} is stale; regenerate with: tools/sbt \"accumulators/Test/runMain xyz.kd5ujc.accumulators.versioned.VersionedTrieVectorGen\""
      )
    }
  }

  test("the vector snapshot's chunks decode, pass the reader against the final head, and restore a store with the final root") {
    IO(new String(Files.readAllBytes(VersionedTrieVectors.path), UTF_8)).flatMap { text =>
      val json = get(io.circe.parser.parse(text))
      val head = get(json.hcursor.downField("head").as[Json])
      val trusted = VersionedTrie.Head[Long, H](
        get(head.hcursor.get[Long]("version")),
        get(xyz.kd5ujc.core.hash.Digest.fromHex[H](get(head.hcursor.get[String]("stateRoot")))),
        get(xyz.kd5ujc.core.hash.Digest.fromHex[H](get(head.hcursor.get[String]("historyRoot"))))
      )
      val chunks = get(json.hcursor.downField("snapshot").downField("chunks").as[List[String]])
        .traverse(c => VersionedTrieWire.decodeChunk[Long, H](get(ByteVector.fromHexDescriptive(c))))
      attempt(implicit h =>
        fresh.flatMap(s => s._2.restoreFrom(trusted, SnapshotBudget.Largest, fs2.Stream.emits(get(chunks))) >> s._2.head)
      ).map { restored =>
        expect
          .same(Right(Some(trusted)), restored)
          .and(expect.same(Right(get(json.hcursor.get[String]("root"))), restored.map(_.fold("")(hd => get(VersionedTrie.root(hd)).hex))))
          .and(expect(get(chunks).size > 3, "several chunks"))
      }
    }
  }

  test("every snapshot budget row, by exact name, is the reader's outcome on the committed chunks within its budget") {
    IO(new String(Files.readAllBytes(VersionedTrieVectors.path), UTF_8)).map { text =>
      // the file read once, through the generated model: one that does not decode stops the test with its cause
      val model = get(
        CanonicalJson
          .parse(text)
          .flatMap(xyz.kd5ujc.models.versioned_trie_vectors.VersionedTrieVectors.codec.decoder.decode(_))
      )
      val json = get(io.circe.parser.parse(text))
      val head = get(json.hcursor.downField("head").as[Json])
      val trusted = VersionedTrie.Head[Long, H](
        get(head.hcursor.get[Long]("version")),
        get(xyz.kd5ujc.core.hash.Digest.fromHex[H](model.head.stateRoot)),
        get(xyz.kd5ujc.core.hash.Digest.fromHex[H](model.head.historyRoot))
      )
      val chunks = get(
        model.snapshot.chunks.toList.traverse(c =>
          VersionedTrieVectors.unhex(c).flatMap(VersionedTrieWire.decodeChunk[Long, H](_).leftMap(VersionedTrieVectors.Error.Versioned(_)))
        )
      )
      val rows = model.snapshot.budgets.toList
      val refused = rows.map(_.outcome).collect { case xyz.kd5ujc.models.versioned_trie_vectors.VtOverBudget(chunk, _, _) => chunk }
      expect
        .same(
          List(
            "items and bytes at the snapshot's totals",
            "items one under the snapshot's total",
            "items one over the snapshot's total",
            "bytes one under the snapshot's total",
            "bytes one over the snapshot's total",
            "items and bytes each one under: the items first",
            "a zero budget: the first state chunk's items first",
            "bytes up to the first state chunk: the second is refused",
            "items up to the state: the first history chunk is refused",
            "items up to the first state chunk, and bytes one under: the second state chunk's items",
            "the largest budget, 2^53 - 1 of each"
          ),
          rows.map(_.name)
        )
        .and(expect.same(6, chunks.size))
        // the refused rows, each at its chunk: the last, the last, the last, the first state chunk, the second, the first
        // history chunk, the second state chunk
        .and(expect.same(List[BigInt](5, 5, 5, 1, 2, 3, 2), refused))
        .and(rows.foldMap { r =>
          val budget = get(SnapshotBudget.of(r.items, r.bytes))
          expect.same(Right(r.outcome), VersionedTrieVectors.budgetOutcome(trusted, chunks, budget).map(VersionedTrieVectors.budgetWire))
        })
    }
  }

  test("every vector proof verifies natively against the final root and gives its recorded answer") {
    IO(new String(Files.readAllBytes(VersionedTrieVectors.path), UTF_8)).map { text =>
      val json = get(io.circe.parser.parse(text))
      val root = get(xyz.kd5ujc.core.hash.Digest.fromHex[H](get(json.hcursor.get[String]("root"))))
      val proofs = get(json.hcursor.downField("proofs").as[List[Json]])
      def bytes(s: String) = get(ByteVector.fromHexDescriptive(s))
      def value(s: String) = get(Cbor.decode(bytes(s)))
      proofs.foldMap { pj =>
        val c = pj.hcursor
        val proof = get(VersionedTrieWire.decodeProof[Long, H](value(get(c.get[String]("cbor")))))
        val at = c.get[Long]("at").toOption
        val answer = c.downField("answer").success.map { a =>
          (a.get[Long]("version").toOption, a.get[String]("stateRoot").toOption).mapN((v, s) =>
            v -> get(xyz.kd5ujc.core.hash.Digest.fromHex[H](s))
          )
        }
        val claims = c.downField("claims").as[List[Json]].getOrElse(Nil).map { cl =>
          key(get(cl.hcursor.get[String]("key"))) -> cl.hcursor.get[String]("value").toOption.map(value)
        }
        get(c.get[String]("kind")) match {
          case "state" =>
            val state = get(VersionedTrieVerifier.verifyState(root, proof))
            claims.foldMap { case (k, v) => expect.same(Right(true), state.holds(k, v)) } |+|
            c.downField("listings").as[List[Json]].getOrElse(Nil).foldMap { l =>
              val n = ns(get(l.hcursor.get[String]("namespace")))
              val es = get(l.hcursor.downField("entries").as[List[Json]])
                .map(e =>
                  key(get(e.hcursor.get[String]("key"))) -> get(VersionedTrie.valueHash[H](value(get(e.hcursor.get[String]("value")))))
                )
              expect.same(Right(es), state.namespace(n))
            }
          case "historical" =>
            val state = get(
              at.toRight(VersionedTrieVectors.Error.MissingAt)
                .flatMap(u => VersionedTrieVerifier.verifyHistoricalKey(root, proof, u).leftMap(VersionedTrieVectors.Error.Versioned(_)))
            )
            claims.foldMap { case (k, v) => expect.same(Right(true), state.holds(k, v)) }
          case "version" =>
            expect.same(
              Right(answer.flatten.map(_._2)),
              at.toRight(VersionedTrieVectors.Error.MissingAt)
                .flatMap(u => VersionedTrieVerifier.verifyVersion(root, proof, u).leftMap(VersionedTrieVectors.Error.Versioned(_)))
            )
          case "asOf" =>
            expect.same(
              Right(answer.flatten),
              at.toRight(VersionedTrieVectors.Error.MissingAt)
                .flatMap(u => VersionedTrieVerifier.verifyAsOf(root, proof, u).leftMap(VersionedTrieVectors.Error.Versioned(_)))
            )
          case "versions" =>
            val versions = c.downField("versions").as[List[Json]].getOrElse(Nil).map { v =>
              get(v.hcursor.get[Long]("version")) -> get(xyz.kd5ujc.core.hash.Digest.fromHex[H](get(v.hcursor.get[String]("stateRoot"))))
            }
            val until = c.get[Long]("until").toOption
            expect
              .same(
                Right(true),
                at.toRight(VersionedTrieVectors.Error.MissingAt)
                  .flatMap(u =>
                    VersionedTrieVerifier.verifyVersions(root, proof, u, until, versions).leftMap(VersionedTrieVectors.Error.Versioned(_))
                  )
              )
              .and(
                expect.same(
                  Right(false),
                  at.toRight(VersionedTrieVectors.Error.MissingAt)
                    .flatMap(u =>
                      VersionedTrieVerifier
                        .verifyVersions(root, proof, u, until, versions.drop(1))
                        .leftMap(VersionedTrieVectors.Error.Versioned(_))
                    )
                )
              )
          case _ =>
            expect(VersionedTrieVerifier.verifyHead(root, proof).isRight, "the head proof verifies")
        }
      }.and(expect.same(10, proofs.size))
    }
  }
}
