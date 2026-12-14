package xyz.kd5ujc.core.bloom

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}

import cats.effect.{ExitCode, IO, IOApp}

import scala.compiletime.constValueTuple
import scala.deriving.Mirror

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{Canonical, CanonicalValue, Cbor, WireProjection}
import xyz.kd5ujc.core.hash.Sha256
import xyz.kd5ujc.core.vectors.VectorJson
import xyz.kd5ujc.core.vectors.VectorJson.{arr, bool, num, obj, str}
import xyz.kd5ujc.models.{bloom_errors => wire, bloom_vectors => vec}
import xyz.kd5ujc.test.{fixture, unexpected}

import scodec.bits.ByteVector
import weaver.SimpleIOSuite

/**
 * Conformance vectors for docs/specs/bloom.md (shared/vectors/bloom_v1.json, schema shared/schemas/bloom-vectors.cddl),
 * written from the reference: an item's indices, filters with their encodings and membership answers, unions and
 * intersections, parameters, and decodings, each refusal a whole `bloom-error`.
 */
object BloomVectors {

  type H = Sha256

  val path: Path = Paths.get("shared", "vectors", "bloom_v1.json")

  private def hex(b: ByteVector): VectorJson = str(b.toHex)

  private def params(bits: Int, hashes: Int): BloomParams = BloomParams(bits, hashes).fixture

  private def cbor(v: CanonicalValue): ByteVector = Cbor.encode(v).fixture

  private def encoded(f: BloomFilter[H]): ByteVector = cbor(BloomFilter.encode(f))

  private def text(s: String): CanonicalValue = CanonicalValue.text(s).fixture

  private def map(es: (String, CanonicalValue)*): CanonicalValue = CanonicalValue.map(es.toList).fixture

  /** A refusal as a row writes it: the wire view's canonical encoding, the whole error. */
  private def refusal(e: BloomError): VectorJson = {
    val v = Canonical[wire.BloomError].canonical(WireProjection[BloomError, wire.BloomError].wire(e)).fixture
    obj("error" -> VectorJson.value(v).fold(other => unexpected(other, s"a Bloom error's encoding: $e"), identity))
  }

  private def outcome[A](r: Either[BloomError, A]): VectorJson = r.fold(refusal, _ => str("accepted"))

  private val abc = ByteVector("abc".getBytes(UTF_8))

  // ---- indices

  private def indexRow(bits: Int, hashes: Int, item: ByteVector): VectorJson = {
    val f = BloomFilter.empty[H](params(bits, hashes))
    val is = f.indices(item)
    // the item, added, sets exactly its indices
    if (f.add(item).setBits != is.distinct.size.toLong) unexpected(is, s"the bits of $item")
    obj(
      "m"       -> num(bits),
      "k"       -> num(hashes),
      "item"    -> hex(item),
      "digest"  -> hex(BloomFilter.tagged[H].apply(item).bytes),
      "indices" -> arr(is.map(i => num(i)))
    )
  }

  private def indices: List[VectorJson] = List(
    indexRow(2048, 4, ByteVector.empty),
    indexRow(2048, 4, abc),
    indexRow(2048, 4, ByteVector.fill(32)(0xff)),
    indexRow(64, 1, abc),
    indexRow(64, 32, ByteVector(0x00)),
    indexRow(BloomParams.MaxBits, BloomParams.MaxHashes, abc)
  )

  // ---- filters

  private def filterRow(
    name:         String,
    p:            BloomParams,
    items:        List[ByteVector],
    values:       List[CanonicalValue],
    itemQueries:  List[ByteVector],
    valueQueries: List[CanonicalValue]
  ): VectorJson = {
    val f = values.foldLeft(BloomFilter.of[H](p, items))((g, v) => g.addValue(v).fixture)
    obj(
      "name"         -> str(name),
      "m"            -> num(p.bits),
      "k"            -> num(p.hashes),
      "items"        -> arr(items.map(hex)),
      "values"       -> arr(values.map(v => hex(cbor(v)))),
      "cbor"         -> hex(encoded(f)),
      "setBits"      -> num(f.setBits),
      "itemQueries"  -> arr(itemQueries.map(q => obj("item" -> hex(q), "contains" -> bool(f.contains(q))))),
      "valueQueries" -> arr(valueQueries.map(v => obj("value" -> hex(cbor(v)), "contains" -> bool(f.containsValue(v).fixture))))
    )
  }

  private val typedValues: List[CanonicalValue] = List(
    CInt(1),
    text("a"),
    CanonicalValue.bytes(ByteVector(0x61, 0x61)),
    CanonicalValue.array(Vector(CInt(1), CNull)).fixture,
    map("k" -> CInt(1))
  )

  private def filters: List[VectorJson] = {
    val ledger = BloomParams.Ledger2048
    // 40 one-byte items in 64 bits with one hash: most queries of other bytes answer true, so false positives show
    val dense = (0 until 40).toList.map(i => ByteVector(i))
    List(
      filterRow("an empty ledger filter", ledger, Nil, Nil, List(ByteVector.empty, abc), List(CInt(1))),
      filterRow(
        "a ledger filter of three items",
        ledger,
        List(ByteVector.empty, abc, ByteVector.fill(32)(0xff)),
        Nil,
        List(ByteVector.empty, abc, ByteVector.fill(32)(0xff), ByteVector("abd".getBytes(UTF_8)), ByteVector(0x00)),
        Nil
      ),
      filterRow(
        "the least filter, 64 bits and one hash, of 40 items: false positives",
        params(64, 1),
        dense,
        Nil,
        dense.take(2) ++ (40 until 64).toList.map(i => ByteVector(i)),
        Nil
      ),
      // a typed value is added as its canonical CBOR: the bytes of int(1) are then present too
      filterRow(
        "a ledger filter of typed values",
        ledger,
        Nil,
        typedValues,
        List(cbor(CInt(1)), abc),
        typedValues :+ CInt(2) :+ text("b")
      ),
      filterRow("4096 bits and 32 hashes, of one item", params(4096, 32), List(abc), Nil, List(abc, ByteVector.empty), Nil)
    )
  }

  // ---- combinations

  private def combinationRow(name: String, left: BloomFilter[H], right: BloomFilter[H]): VectorJson = {
    val o = (left.union(right), left.intersect(right)) match {
      case (Right(u), Right(i))         => obj("union" -> hex(encoded(u)), "intersect" -> hex(encoded(i)))
      case (Left(a), Left(b)) if a == b => refusal(a)
      case other                        => unexpected(other, s"$name: union and intersection agree")
    }
    obj("name" -> str(name), "left" -> hex(encoded(left)), "right" -> hex(encoded(right)), "outcome" -> o)
  }

  private def combinations: List[VectorJson] = {
    val ledger = BloomParams.Ledger2048
    val (a, b, c) = (ByteVector(0x61), ByteVector(0x62), ByteVector(0x63))
    List(
      combinationRow("two ledger filters sharing an item", BloomFilter.of[H](ledger, List(a, b)), BloomFilter.of[H](ledger, List(b, c))),
      combinationRow("an empty ledger filter and one of an item", BloomFilter.empty[H](ledger), BloomFilter.of[H](ledger, List(a))),
      combinationRow(
        "filters of 2048 and 1024 bits: refused",
        BloomFilter.of[H](ledger, List(a)),
        BloomFilter.of[H](params(1024, 4), List(a))
      ),
      combinationRow(
        "filters of 4 and 3 hashes: refused",
        BloomFilter.of[H](ledger, List(a)),
        BloomFilter.of[H](params(2048, 3), List(a))
      )
    )
  }

  // ---- parameters

  private def paramsRow(bits: Int, hashes: Int): VectorJson =
    obj("m" -> num(bits), "k" -> num(hashes), "outcome" -> outcome(BloomParams(bits, hashes)))

  private def paramsRows: List[VectorJson] = List(
    paramsRow(64, 1),
    paramsRow(2048, 4),
    paramsRow(BloomParams.MaxBits, BloomParams.MaxHashes),
    paramsRow(32, 4),
    paramsRow(0, 4),
    paramsRow(-64, 4),
    paramsRow(96, 4),
    paramsRow(BloomParams.MaxBits * 2, 4),
    paramsRow(Int.MaxValue, 4),
    paramsRow(Int.MinValue, 4),
    paramsRow(2048, 0),
    paramsRow(2048, -1),
    paramsRow(2048, 33),
    paramsRow(2048, Int.MinValue),
    // both out of range: the bits first
    paramsRow(100, 0),
    paramsRow(Int.MaxValue, Int.MinValue)
  )

  // ---- decodings

  private def decodingRow(name: String, v: CanonicalValue): VectorJson = {
    val decoded = BloomFilter.decode[H](v)
    // what decodes encodes to the same bytes again
    decoded.foreach(f => if (encoded(f) != cbor(v)) unexpected(name, "a decoded filter re-encodes to its bytes"))
    obj("name" -> str(name), "cbor" -> hex(cbor(v)), "outcome" -> outcome(decoded))
  }

  private def filterValue(m: CanonicalValue, k: CanonicalValue, b: CanonicalValue): CanonicalValue = map("m" -> m, "k" -> k, "b" -> b)

  private def big(n: BigInt): CanonicalValue = CanonicalValue.int(n).fixture

  private def zeros(n: Int): CanonicalValue = CanonicalValue.bytes(ByteVector.low(n.toLong))

  private def decodings: List[VectorJson] = {
    val twoTo31 = BigInt(1) << 31
    List(
      decodingRow(
        "a ledger filter of two items",
        BloomFilter.encode(BloomFilter.of[H](BloomParams.Ledger2048, List(abc, ByteVector.empty)))
      ),
      decodingRow("the least filter, empty", filterValue(CInt(64), CInt(1), zeros(8))),
      decodingRow("an array: not a map", CanonicalValue.array(Vector(CInt(64), CInt(1), zeros(8))).fixture),
      decodingRow("null: not a map", CNull),
      decodingRow("a map without b", map("m" -> CInt(64), "k" -> CInt(1))),
      decodingRow("a map with a fourth key", map("m" -> CInt(64), "k" -> CInt(1), "b" -> zeros(8), "x" -> CInt(0))),
      decodingRow("a map of m, k and c", map("m" -> CInt(64), "k" -> CInt(1), "c" -> zeros(8))),
      decodingRow("precedence: a map without b, whose m is text: the shape first", map("m" -> text("64"), "k" -> CInt(1))),
      decodingRow("an m that is text", filterValue(text("64"), CInt(1), zeros(8))),
      decodingRow("a k that is bytes", filterValue(CInt(64), CanonicalValue.bytes(ByteVector(1)), zeros(8))),
      decodingRow("a b that is text", filterValue(CInt(64), CInt(1), text(""))),
      decodingRow("an m of 2^31, past 32 bits", filterValue(big(twoTo31), CInt(1), zeros(8))),
      decodingRow("a k of -2^31 - 1, past 32 bits", filterValue(CInt(64), big(-twoTo31 - 1), zeros(8))),
      decodingRow("an m of -2^31, within 32 bits", filterValue(big(-twoTo31), CInt(1), zeros(8))),
      decodingRow("precedence: an m of 100, and a b that is text: the fields first", filterValue(CInt(100), CInt(4), text(""))),
      decodingRow("an m of 100, not a power of two", filterValue(CInt(100), CInt(4), zeros(12))),
      decodingRow("an m of 2^25, over the most bits", filterValue(big(BigInt(1) << 25), CInt(4), zeros(8))),
      decodingRow("precedence: an m of 100, and a k of 0: the bits first", filterValue(CInt(100), CInt(0), zeros(0))),
      decodingRow("a k of 0", filterValue(CInt(64), CInt(0), zeros(8))),
      decodingRow("a k of 33", filterValue(CInt(64), CInt(33), zeros(8))),
      decodingRow("precedence: a k of 0, and an empty b: the hashes first", filterValue(CInt(64), CInt(0), zeros(0))),
      decodingRow("a b one byte short", filterValue(CInt(64), CInt(1), zeros(7))),
      decodingRow("a b one byte long", filterValue(CInt(64), CInt(1), zeros(9))),
      decodingRow("an empty b for 2048 bits", filterValue(CInt(2048), CInt(4), zeros(0)))
    )
  }

  def build: VectorJson =
    obj(
      "spec"         -> str("docs/specs/bloom.md"),
      "version"      -> num(1),
      "hash"         -> str("SHA-256"),
      "tag"          -> str(BloomFilter.Tag),
      "indices"      -> arr(indices),
      "filters"      -> arr(filters),
      "combinations" -> arr(combinations),
      "params"       -> arr(paramsRows),
      "decodings"    -> arr(decodings)
    )

  def render: String = VectorJson.pretty(build) + "\n"
}

object BloomVectorGen extends IOApp {
  def run(args: List[String]): IO[ExitCode] =
    IO.blocking(Files.write(BloomVectors.path, BloomVectors.render.getBytes(UTF_8))).as(ExitCode.Success)
}

object BloomVectorsSuite extends SimpleIOSuite {

  final case class ReadFailure(cause: xyz.kd5ujc.core.canonical.CanonicalError | xyz.kd5ujc.core.canonical.DecodeFailure)
      extends RuntimeException(cause.toString)

  private val vectors: IO[vec.BloomVectors] =
    IO.blocking(new String(Files.readAllBytes(BloomVectors.path), UTF_8))
      .flatMap(text =>
        xyz.kd5ujc.core.canonical.CanonicalJson
          .parse(text)
          .flatMap(vec.BloomVectors.codec.decoder.decode(_))
          .left
          .map(ReadFailure(_))
          .fold(IO.raiseError, IO.pure)
      )

  inline def kinds[T](using m: Mirror.SumOf[T]): List[String] =
    constValueTuple[m.MirroredElemLabels].productIterator.map(_.toString).toList

  test("the committed file reads through its generated model, with exactly its rows in each section") {
    vectors.map { v =>
      expect
        .same(List(6, 5, 4, 16, 24), List(v.indices.size, v.filters.size, v.combinations.size, v.params.size, v.decodings.size))
    }
  }

  test("every BloomError kind has a row, and the schema lists the reference's kinds in its order") {
    vectors.map { v =>
      val refused = (v.params.map(_.outcome) ++ v.decodings.map(_.outcome) ++ v.combinations.map(_.outcome)).collect {
        case vec.BloomRefused(e) => e.kind
      }
      val all = wire.BloomErrorKind.values.toList
      expect(all.filterNot(refused.toSet).isEmpty, s"no vector row pins ${all.filterNot(refused.toSet).mkString(", ")}")
        .and(expect.same(kinds[BloomError], all.map(_.wire)))
    }
  }

  test("committed Bloom vectors match the reference implementation") {
    IO.blocking(new String(Files.readAllBytes(BloomVectors.path), UTF_8)).map { committed =>
      expect(
        committed == BloomVectors.render,
        s"${BloomVectors.path} is stale; regenerate with: tools/sbt \"core/Test/runMain xyz.kd5ujc.core.bloom.BloomVectorGen\""
      )
    }
  }
}
