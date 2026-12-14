package xyz.kd5ujc.core.canonical

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.hash.{Hasher, Sha256}
import xyz.kd5ujc.test.fixture

import scodec.bits.ByteVector
import weaver.SimpleIOSuite

object ByteSourceSuite extends SimpleIOSuite {

  pureTest("a source of a hundred thousand concatenations writes and hashes without growing the stack") {
    val n = 100000
    val chained = (0 until n).foldLeft(ByteSource.empty)((src, i) => src ++ ByteSource.byte(i & 0xff))
    val nested = (0 until n).foldLeft(ByteSource.empty)((src, i) => ByteSource.byte(i & 0xff) ++ src)
    val bytes = ByteVector((0 until n).map(i => (i & 0xff).toByte))
    expect(chained.toByteVector == bytes, "appended, in order")
      .and(expect(nested.toByteVector == bytes.reverse, "prepended, in order"))
      .and(expect(Hasher[Sha256].digestOf(chained) == Hasher[Sha256].digest(bytes), "hashed as the bytes"))
  }

  /**
   * A source of every kind of piece: a byte, byte strings shorter and longer than a window, an encoding with a head of
   * every width and a text of 1- to 4-byte characters, a byte, an empty byte string, and an encoding again.
   */
  private val pieces: List[(ByteSource, ByteVector)] = {
    val value = CanonicalValue
      .array(
        Vector(
          CInt(Long.MaxValue),
          CInt(-70000L),
          CanonicalValue.text("aé中😀" * 7).fixture,
          CBytes(ByteVector.fill(300)(3)),
          CanonicalValue.map(List("bb" -> CInt(1L), "a" -> True)).fixture
        )
      )
      .fixture
    val bytes = ByteVector((0 until 1500).map(i => (i * 7).toByte))
    List(
      ByteSource.byte(0x01)               -> ByteVector(0x01),
      ByteSource.bytes(bytes.take(5))     -> bytes.take(5),
      Cbor.source(value).fixture          -> CanonicalGens.encoded(value),
      ByteSource.bytes(bytes)             -> bytes,
      ByteSource.byte(0xff)               -> ByteVector(0xff),
      ByteSource.bytes(ByteVector.empty)  -> ByteVector.empty,
      Cbor.source(CInt(1L << 32)).fixture -> CanonicalGens.encoded(CInt(1L << 32))
    )
  }

  pureTest("each piece written across a window's edge, at every split, is kept and absorbed in order") {
    val source = pieces.map(_._1).foldLeft(ByteSource.empty)(_ ++ _)
    val bytes = pieces.map(_._2).foldLeft(ByteVector.empty)(_ ++ _)
    val windows = (1 to 20).toList ++ List(511, Hasher.Window, 513, bytes.size.toInt, bytes.size.toInt + 1)
    expect
      .same(bytes, source.toByteVector)
      .and(expect.same(windows.map(w => w -> Absorbed.expected(bytes, w)), windows.map(w => w -> Absorbed.of(source, w))))
      .and(expect.same(Hasher[Sha256].digest(bytes), Hasher[Sha256].digestOf(source)))
  }

  pureTest("an empty source absorbs nothing, and keeps no bytes") {
    expect
      .same(Absorbed(ByteVector.empty, Vector.empty), Absorbed.of(ByteSource.empty, 1))
      .and(expect.same(Absorbed(ByteVector.empty, Vector.empty), Absorbed.of(ByteSource.bytes(ByteVector.empty), Hasher.Window)))
      .and(expect.same(ByteVector.empty, ByteSource.empty.toByteVector))
  }
}
