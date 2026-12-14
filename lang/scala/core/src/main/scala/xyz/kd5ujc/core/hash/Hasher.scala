package xyz.kd5ujc.core.hash

import cats.syntax.either._
import cats.{Eq, Show}

import scala.annotation.tailrec

import xyz.kd5ujc.core.canonical.{Absorber, ByteSource, Preview}

import org.bouncycastle.crypto.ExtendedDigest
import org.bouncycastle.crypto.digests.{Blake2bDigest, KeccakDigest, SHA256Digest, SHA3Digest, SHA512Digest}
import scodec.bits.ByteVector

/** Hash algorithm tags: uninhabited types that index [[Digest]] and [[Hasher]]. */
sealed trait Sha256
sealed trait Sha512
sealed trait Sha3_256

/** Keccak-256 as Ethereum uses it: the pre-standard padding, not SHA3-256's. */
sealed trait Keccak256
sealed trait Sha3_512
sealed trait Blake2b256
sealed trait Blake2b512

/** A digest produced by algorithm `H`; digests of different algorithms never compare or mix. */
sealed abstract case class Digest[H](bytes: ByteVector) {
  def hex: String = bytes.toHex
}

object Digest {

  def fromBytes[H](bytes: ByteVector)(implicit H: Hasher[H]): Either[HashError, Digest[H]] =
    Either.cond(bytes.size == H.outputSize, new Digest[H](bytes) {}, HashError.InvalidLength(H.algorithm, H.outputSize, bytes.size))

  /**
   * The digest of its hex: an optional `0x`, then exactly twice the output size in ASCII hex digits, either case
   * (docs/specs/canonical-encoding.md §4). Digits past that width are refused as `InvalidLength` before the text is
   * decoded, reading at most one digit past it (docs/specs/conformance.md §8): a character that is not a hex digit
   * within that reach is `InvalidHex` at its offset, so the outcome is the same in every language's string units.
   */
  def fromHex[H](text: String)(implicit H: Hasher[H]): Either[HashError, Digest[H]] = {
    val from = if (text.startsWith("0x")) 2 else 0
    val digits = (text.length - from).toLong
    val width = 2 * H.outputSize
    if (digits > width)
      Hex
        .firstNonDigit(text, from, from + width.toInt + 1)
        .fold(HashError.InvalidLength(H.algorithm, H.outputSize, (digits + 1) / 2): HashError)(i => HashError.InvalidHex(i.toLong))
        .asLeft
    else Hex.decode(text, from).flatMap(fromBytes[H])
  }

  private[hash] def unsafe[H](bytes: ByteVector): Digest[H] = new Digest[H](bytes) {}

  /** Digests are byte strings in the canonical data model. */
  implicit def digestCanonical[H]: xyz.kd5ujc.core.canonical.Canonical[Digest[H]] =
    xyz.kd5ujc.core.canonical.Canonical.total(d => xyz.kd5ujc.core.canonical.CanonicalValue.bytes(d.bytes))

  implicit def digestEq[H]: Eq[Digest[H]] = Eq.fromUniversalEquals

  /**
   * Unsigned bytewise lexicographic order, read in place up to the first difference. Collections keyed by digests use
   * it and never a hash code: a digest's JVM hash code is 32 bits of its bytes, which a peer choosing content can grind.
   */
  implicit def digestOrdering[H]: Ordering[Digest[H]] = (a, b) => xyz.kd5ujc.core.canonical.Cbor.compareBytes(a.bytes, b.bytes)
  implicit def digestShow[H]: Show[Digest[H]] = Show.show(_.hex)
}

/** A pure hash function. Instances wrap BouncyCastle digests: each call uses a fresh digest object and fresh arrays. */
trait Hasher[H] {

  /** The algorithm, as an error names it. */
  def algorithm: HashAlgorithm

  /** The name the specs and vectors write (`"SHA-256"`). */
  def name: String = algorithm.wire
  def outputSize: Long

  /** The compression function's input block size in bytes (HMAC, `expand_message_xmd`). */
  def blockSize: Long

  def digest(data: ByteVector): Digest[H] = digestOf(ByteSource.bytes(data))

  /**
   * The digest of `source`'s bytes, absorbed as they are written, a window at a time: an encoding hashed this way is
   * never built, so the memory is the hash's state and a window of [[Hasher.Window]] bytes, whatever the length.
   */
  def digestOf(source: ByteSource): Digest[H]
}

object Hasher {

  def apply[H](implicit H: Hasher[H]): Hasher[H] = H

  implicit val sha256: Hasher[Sha256] = bouncyCastle(HashAlgorithm.Sha256, () => new SHA256Digest())
  implicit val sha512: Hasher[Sha512] = bouncyCastle(HashAlgorithm.Sha512, () => new SHA512Digest())
  implicit val sha3_256: Hasher[Sha3_256] = bouncyCastle(HashAlgorithm.Sha3_256, () => new SHA3Digest(256))
  implicit val sha3_512: Hasher[Sha3_512] = bouncyCastle(HashAlgorithm.Sha3_512, () => new SHA3Digest(512))
  implicit val keccak256: Hasher[Keccak256] = bouncyCastle(HashAlgorithm.Keccak256, () => new KeccakDigest(256))
  implicit val blake2b256: Hasher[Blake2b256] = bouncyCastle(HashAlgorithm.Blake2b256, () => new Blake2bDigest(256))
  implicit val blake2b512: Hasher[Blake2b512] = bouncyCastle(HashAlgorithm.Blake2b512, () => new Blake2bDigest(512))

  /** Every hash function of docs/specs/canonical-encoding.md §4. */
  val all: Vector[Hasher[?]] = Vector(sha256, sha512, sha3_256, sha3_512, keccak256, blake2b256, blake2b512)

  /** The hash function with this name, as the specs and vectors write it (`"SHA-256"`); any other is previewed. */
  def named(name: String): Either[HashError, Hasher[?]] =
    HashAlgorithm.fromWire(name).map(of).toRight(HashError.UnknownAlgorithm(Preview.of(name)))

  /** The hash function of `algorithm`. */
  def of(algorithm: HashAlgorithm): Hasher[?] = algorithm match {
    case HashAlgorithm.Sha256     => sha256
    case HashAlgorithm.Sha512     => sha512
    case HashAlgorithm.Sha3_256   => sha3_256
    case HashAlgorithm.Sha3_512   => sha3_512
    case HashAlgorithm.Keccak256  => keccak256
    case HashAlgorithm.Blake2b256 => blake2b256
    case HashAlgorithm.Blake2b512 => blake2b512
  }

  /**
   * The window a source is absorbed through ([[Hasher.digestOf]]): bytes are written into it, an encoding's as its walk
   * writes them and a byte string's copied from any offset in O(1) (it is flat), and each full window is absorbed in
   * one `update`. So small pieces (heads, keys) cost no call each, and nothing longer than the window is copied out or
   * materialised, whatever its length: a lazy chunk (`ByteVector.fill`) is read a window at a time.
   */
  val Window: Int = 512

  /**
   * Primitive boundary: BouncyCastle digests are mutable, but each call builds its own instance, and the window it
   * absorbs through (`ByteSource.absorbedBy`) is the call's own, passed to `update` only to be read. `update` and
   * `doFinal` cannot throw here: bounds come from the arrays themselves, every `update` is at most the window's length,
   * and the output buffer is sized by `getDigestSize`.
   */
  private[hash] def bouncyCastle[H](id: HashAlgorithm, make: () => ExtendedDigest): Hasher[H] =
    new Hasher[H] {
      val algorithm: HashAlgorithm = id
      val outputSize: Long = make().getDigestSize.toLong
      val blockSize: Long = make().getByteLength.toLong

      /** Bytes no longer than the window are hashed in one `update`, as before streaming; longer ones through it. */
      override def digest(data: ByteVector): Digest[H] =
        if (data.size > Window.toLong) digestOf(ByteSource.bytes(data))
        else {
          val d = make()
          val in = data.toArray
          val out = new Array[Byte](d.getDigestSize)
          d.update(in, 0, in.length)
          d.doFinal(out, 0)
          Digest.unsafe[H](ByteVector.view(out))
        }

      def digestOf(source: ByteSource): Digest[H] = {
        val d = make()
        val absorber: Absorber = (window, length) => d.update(window, 0, length)
        source.absorbedBy(absorber, Window)
        val out = new Array[Byte](d.getDigestSize)
        d.doFinal(out, 0)
        Digest.unsafe[H](ByteVector.view(out))
      }
    }
}

/**
 * A hash refusal, by kind (docs/specs/conformance.md §6): generated from `shared/schemas/hash-errors.cddl`, as the
 * Rust and TypeScript SDKs' are. Caller text is held as a [[Preview]], never as itself.
 */
export xyz.kd5ujc.models.hash_errors.{ExpansionRefusal, HashAlgorithm, HashError, HashErrorKind}

/** Hexadecimal text as the hash API reads it: ASCII digits and letters `a`-`f` in either case, two per byte. */
private[hash] object Hex {

  private def isDigit(c: Char): Boolean = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')

  /** The offset of the first character in `[from, until)` of `s` that is not a hex digit. */
  @tailrec
  def firstNonDigit(s: String, from: Int, until: Int): Option[Int] =
    if (from >= until || from >= s.length) None
    else if (!isDigit(s.charAt(from))) Some(from)
    else firstNonDigit(s, from + 1, until)

  /**
   * The bytes of `s` from `from` on. `InvalidHex` names the first character that is not a hex digit, or else, for an
   * odd number of digits, the text's length: every character before either is ASCII, so the offset is the same in
   * UTF-16 units, UTF-8 bytes and code points.
   */
  def decode(s: String, from: Int): Either[HashError, ByteVector] =
    firstNonDigit(s, from, s.length)
      .orElse(Option.when((s.length - from) % 2 != 0)(s.length))
      .map(i => HashError.InvalidHex(i.toLong))
      .toLeft(())
      .flatMap(_ => ByteVector.fromHex(s.substring(from)).toRight(HashError.InvalidHex(from.toLong)))
}
