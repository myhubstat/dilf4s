package xyz.kd5ujc.core.canonical

import scodec.bits.ByteVector

/**
 * Bytes not yet built: a sequence of pieces (a byte, a byte string, a value's encoding), written in order by one loop
 * into the one state every encoding is written into ([[Filling]]). A hash absorbs a source a window at a time
 * ([[absorbedBy]]), so an encoding streamed into it never exists whole, and concatenating any number of sources stays
 * stack-safe. Only this library makes pieces: a value's encoding only once its length is known to fit (`Cbor.source`),
 * or for one of its own fixed-shape records (`Cbor.recordSource`).
 */
final class ByteSource private (private val pieces: Vector[ByteSource.Piece]) {

  /** The pieces written into `f`, in order. */
  private[canonical] def writeTo[R](f: Filling[R]): Filling[R] = pieces.foldLeft(f)(ByteSource.written)

  /** This source's bytes, then `next`'s. */
  def ++(next: ByteSource): ByteSource = new ByteSource(pieces ++ next.pieces)

  /**
   * The bytes passed to `into` a window of `window` bytes at a time, each full window as it fills and the rest at the
   * end, never held whole: how a hash takes a source (`Hasher.digestOf`).
   */
  private[kd5ujc] def absorbedBy(into: Absorber, window: Int): Unit = writeTo(Filling.absorbed(into, window)).ended

  /**
   * The bytes, built into one array: O(their length) memory, so a hash takes the source itself instead. A source has
   * no weight to refuse from, so only this library's tests build one whole, each far within `Cbor.MaxEncodedBytes`; a
   * value's encoding is built within a limit by `Cbor.encodeWithin`.
   */
  private[canonical] def toByteVector: FlatBytes = writeTo(Filling.kept(ByteSource.FirstArray)).ended
}

object ByteSource {

  /** One run of bytes, written by one step of [[ByteSource.writeTo]]'s loop. */
  sealed private[canonical] trait Piece

  private[canonical] object Piece {

    /** One byte, its low 8 bits. */
    final case class Octet(value: Int) extends Piece

    /** A byte string, flat ([[FlatBytes]]): written from any offset in O(1). */
    final case class Octets(value: FlatBytes) extends Piece

    /** A value's canonical encoding, written by `Cbor`'s walk. */
    final case class Encoding(value: CanonicalValue) extends Piece
  }

  private def written[R](f: Filling[R], piece: Piece): Filling[R] =
    piece match {
      case Piece.Octet(b)        => f.byte(b)
      case Piece.Octets(b)       => Filling.bytes(f, b, 0L)
      case Piece.Encoding(value) => Cbor.filled(f, value)
    }

  /** The first array [[ByteSource.toByteVector]] writes into: later ones grow with the bytes. */
  private val FirstArray: Long = 256L

  private def of(piece: Piece): ByteSource = new ByteSource(Vector(piece))

  /** `value`'s canonical encoding, for a caller that has checked its length, or for one of this library's records. */
  private[canonical] def encoding(value: CanonicalValue): ByteSource = of(Piece.Encoding(value))

  val empty: ByteSource = new ByteSource(Vector.empty)

  def byte(b: Int): ByteSource = of(Piece.Octet(b))

  /** The bytes of `b`, flattened once, here ([[FlatBytes]]: O(1) when `b` already is, as every canonical byte string is). */
  def bytes(b: ByteVector): ByteSource = of(Piece.Octets(FlatBytes(b)))
}
