package xyz.kd5ujc.core.canonical

import java.nio.ByteBuffer

import scala.annotation.tailrec

import scodec.bits.ByteVector

/**
 * Where an absorbed write's bytes go, a window at a time: a hash's `update` (`Hasher.digestOf`). It is called once per
 * full window and once at the end for the rest, never per byte or per node, so how it dispatches does not reach the
 * walk's speed per byte.
 */
private[kd5ujc] trait Absorber {
  def absorb(window: Array[Byte], length: Int): Unit
}

/**
 * Bytes written in place: the one state every encoding and every [[ByteSource]] is written into, local to one call.
 * Bytes go into `current` from its start (its position counts them). What becomes of `current` once it is full is its
 * [[Filling.Mode]]'s, and is decided only then ([[next]]), off the path a byte takes: it is kept and a new array, as
 * long as all the bytes before it, takes over ([[Filling.Mode.Keep]], for `Cbor.encodeWithin`), or it is passed to a
 * hash and reused ([[Filling.Mode.Absorb]]). The writer calls this one final class's own methods, so no write goes
 * through a call site that different modes dispatch at: how fast a byte is written does not depend on what else the
 * process has written or hashed.
 * Every array is created here, written only through this state, and leaves only in [[ended]], once the writer is done
 * with it; an absorbed window leaves, to the [[Absorber]], only to be read before it is written again. A writer uses
 * each state once, passing on the one a write returns.
 *
 * @param before
 *   the bytes kept in the mode's arrays before `current`'s first; 0 while bytes are absorbed, whose state is the same
 *   one from window to window
 * @tparam R
 *   what the writing gives at its end ([[ended]]): the bytes kept, or nothing once they are absorbed
 */
final private[canonical] class Filling[R] private (mode: Filling.Mode[R], current: ByteBuffer, before: Long) {

  def byte(b: Int): Filling[R] =
    if (current.hasRemaining) {
      current.put(b.toByte)
      this
    } else next(1L).byte(b)

  /**
   * A CBOR head: major type `major` and `argument`, read as an unsigned 64-bit number, in its shortest form (1, 2, 3, 5
   * or 9 bytes, the argument big-endian), written at once when the array has room for the longest.
   */
  def head(major: Int, argument: Long): Filling[R] = {
    val mt = major << 5
    if (current.remaining < 9) Filling.bigEndian(byte(mt | Filling.info(argument)), argument, Filling.argumentBytes(argument) - 1)
    else {
      if (below(argument, 24)) current.put((mt | argument.toInt).toByte)
      else if (below(argument, 0x100)) current.put((mt | 24).toByte).put(argument.toByte)
      else if (below(argument, 0x10000)) current.put((mt | 25).toByte).putShort(argument.toShort)
      else if (below(argument, 1L << 32)) current.put((mt | 26).toByte).putInt(argument.toInt)
      else current.put((mt | 27).toByte).putLong(argument)
      this
    }
  }

  private def below(argument: Long, bound: Long): Boolean = java.lang.Long.compareUnsigned(argument, bound) < 0

  /** As many of `b`'s bytes from `from` on as fit in `current`, and how many that is. */
  private def take(b: FlatBytes, from: Long): Int = {
    val n = math.min(b.size - from, current.remaining.toLong).toInt
    b.copyToArray(current.array, current.position, from, n)
    current.position(current.position + n)
    n
  }

  /** As many of `a`'s bytes from `from` on as fit in `current`, and how many that is. */
  private def take(a: Array[Byte], from: Int): Int = {
    val n = math.min(a.length - from, current.remaining)
    current.put(a, from, n)
    n
  }

  /**
   * What the writing gives, once it is done. Kept, the bytes in one array: the only one as it is, a view of the bytes
   * written in it (at most [[Filling.Slack]] fewer than its length, as `Cbor.encodeWithin` sizes it), or else every
   * array copied once into a new one. Absorbed, nothing: the last window's bytes are passed on here.
   */
  def ended: R =
    mode match {
      case Filling.Mode.Keep(full) =>
        if (full.isEmpty) FlatBytes(ByteVector.view(current.array, 0, current.position))
        else FlatBytes.view(Filling.joined(full, current.array, current.position, before + current.position))
      case Filling.Mode.Absorb(into) => if (current.position > 0) into.absorb(current.array, current.position)
    }

  /**
   * The state once `current` is full: kept, with a new array of at least `needed` bytes, as long as all before it, or
   * passed to the hash and written again from its start. Keeping needs the whole output within `Cbor.MaxEncodedBytes`,
   * so no array outgrows the JVM's: `Cbor.encodeWithin` and `Cbor.encodeAfter` check it before writing (the latter
   * counting its prefix), and `ByteSource.toByteVector`, unchecked, builds only this library's tests' sources, far
   * within it. Past it the next array would be empty, and a write would never end.
   */
  private def next(needed: Long): Filling[R] = {
    val written = current.position
    mode match {
      case Filling.Mode.Keep(full) =>
        val total = before + written
        val length = math.min(math.max(needed, total), Cbor.MaxEncodedBytes - total)
        new Filling(Filling.Mode.Keep(current.array :: full), ByteBuffer.allocate(length.toInt), total)
      case Filling.Mode.Absorb(into) =>
        into.absorb(current.array, written)
        current.clear()
        this
    }
  }
}

private[canonical] object Filling {

  /**
   * What becomes of a full array, and what the writing gives at its end: each a case of its own, matched only when an
   * array fills and when the writing ends.
   */
  sealed trait Mode[R]

  object Mode {

    /** Every array kept, `full` the filled ones, the latest first; the bytes are joined once, at the end. */
    final case class Keep(full: List[Array[Byte]]) extends Mode[FlatBytes]

    /** Each full window passed to `into` and written again; the last, part-filled, at the end. */
    final case class Absorb(into: Absorber) extends Mode[Unit]
  }

  /**
   * What an array of a value's weight is given beyond it: no encoding is shorter than its value's weight, and one
   * without wide numbers is rarely more than a few bytes longer (a text's head, an array's or a map's count past 23).
   */
  val Slack: Long = 16L

  /** Bytes to keep, with room for `capacity` at first (at least 1, and at most `Cbor.MaxEncodedBytes`). */
  def kept(capacity: Long): Filling[FlatBytes] =
    new Filling(Mode.Keep(Nil), ByteBuffer.allocate(math.min(math.max(capacity, 1L), Cbor.MaxEncodedBytes).toInt), 0L)

  /** Bytes passed to `into` a window of `window` bytes at a time (at least 1). */
  def absorbed(into: Absorber, window: Int): Filling[Unit] = new Filling(Mode.Absorb(into), ByteBuffer.allocate(math.max(window, 1)), 0L)

  /** `b`'s bytes from `from` on, into as many arrays or windows as they take. */
  @tailrec
  def bytes[R](s: Filling[R], b: FlatBytes, from: Long): Filling[R] = {
    val end = from + s.take(b, from)
    if (end < b.size) bytes(s.next(b.size - end), b, end) else s
  }

  /** `a`'s bytes from `from` on, into as many arrays or windows as they take. */
  @tailrec
  def array[R](s: Filling[R], a: Array[Byte], from: Int): Filling[R] = {
    val end = from + s.take(a, from)
    if (end < a.length) array(s.next((a.length - end).toLong), a, end) else s
  }

  /**
   * The UTF-8 of well-formed text (a surrogate pair is one code point of 4 bytes) from character `i` on, a character at
   * a time: no copy of the text, and no array besides the encoding's.
   */
  @tailrec
  def utf8[R](s: Filling[R], t: String, i: Int): Filling[R] =
    if (i >= t.length) s
    else {
      val c = t.charAt(i).toInt
      if (c < 0x80) utf8(s.byte(c), t, i + 1)
      else if (c < 0x800) utf8(s.byte(0xc0 | (c >> 6)).byte(0x80 | (c & 0x3f)), t, i + 1)
      else if (Character.isHighSurrogate(t.charAt(i))) {
        val cp = Character.toCodePoint(t.charAt(i), t.charAt(i + 1))
        utf8(s.byte(0xf0 | (cp >> 18)).byte(0x80 | ((cp >> 12) & 0x3f)).byte(0x80 | ((cp >> 6) & 0x3f)).byte(0x80 | (cp & 0x3f)), t, i + 2)
      } else utf8(s.byte(0xe0 | (c >> 12)).byte(0x80 | ((c >> 6) & 0x3f)).byte(0x80 | (c & 0x3f)), t, i + 1)
    }

  /** A head's additional information for `argument`: the argument itself below 24, else the width that follows. */
  private def info(argument: Long): Int =
    argumentBytes(argument) match {
      case 0 => argument.toInt
      case 1 => 24
      case 2 => 25
      case 4 => 26
      case _ => 27
    }

  /** How many bytes follow a head's first for `argument`, read as an unsigned 64-bit number. */
  private def argumentBytes(argument: Long): Int =
    if (java.lang.Long.compareUnsigned(argument, 24) < 0) 0
    else if (java.lang.Long.compareUnsigned(argument, 0x100) < 0) 1
    else if (java.lang.Long.compareUnsigned(argument, 0x10000) < 0) 2
    else if (java.lang.Long.compareUnsigned(argument, 1L << 32) < 0) 4
    else 8

  /** `argument`'s bytes from byte `byte` (0 the lowest) down, big-endian, a byte at a time. */
  @tailrec
  private def bigEndian[R](s: Filling[R], argument: Long, byte: Int): Filling[R] =
    if (byte < 0) s else bigEndian(s.byte(((argument >>> (8 * byte)) & 0xff).toInt), argument, byte - 1)

  /** The full arrays (the latest first), then `lastLength` bytes of `last`, end to end in one array of `length`. */
  private def joined(full: List[Array[Byte]], last: Array[Byte], lastLength: Int, length: Long): Array[Byte] = {
    val out = new Array[Byte](length.toInt)
    System.arraycopy(last, 0, out, length.toInt - lastLength, lastLength)
    copied(full, out, length.toInt - lastLength)
  }

  /** `parts` (the latest first) copied into `out`, the latest ending at `end`. */
  @tailrec
  private def copied(parts: List[Array[Byte]], out: Array[Byte], end: Int): Array[Byte] =
    parts match {
      case Nil => out
      case part :: rest =>
        System.arraycopy(part, 0, out, end - part.length, part.length)
        copied(rest, out, end - part.length)
    }
}
