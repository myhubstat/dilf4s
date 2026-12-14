/*
 * Ported from the user's Bifrost BloomFilter (co.topl.modifier.block.BloomFilter, 2020, MPL-2.0), itself modelled on
 * the Ethereum logs bloom. Changes: parameterised size and hash count; Kirsch–Mitzenmacher double hashing from one
 * tagged digest (k different bits per item, one hash call instead of four); immutable bits with consistent equality;
 * typed errors instead of `require`; union, intersection and a canonical encoding.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
 * distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/. The rest of dilf4s is Apache-2.0
 * (NOTICE).
 */
package xyz.kd5ujc.core.bloom

import cats.syntax.all._

import xyz.kd5ujc.core.canonical.CanonicalValue._
import xyz.kd5ujc.core.canonical.{Canonical, CanonicalError, CanonicalValue, Cbor, WireProjection}
import xyz.kd5ujc.core.hash.{Digest, DomainTag, Hasher, TaggedHash}

import scodec.bits.{BitVector, ByteVector}

/** Filter size `bits` (a power of two, 64..2^24) and hash count `hashes` (1..32). */
sealed abstract case class BloomParams(bits: Int, hashes: Int)

object BloomParams {

  val MinBits: Int = xyz.kd5ujc.models.limits.BloomMinBits
  val MaxBits: Int = xyz.kd5ujc.models.limits.BloomMaxBits
  val MaxHashes: Int = xyz.kd5ujc.models.limits.BloomMaxHashes

  def apply(bits: Int, hashes: Int): Either[BloomError, BloomParams] =
    if (bits < MinBits || bits > MaxBits || Integer.bitCount(bits) != 1)
      BloomError.InvalidBits(bits, MinBits, MaxBits).asLeft
    else if (hashes < 1 || hashes > MaxHashes) BloomError.InvalidHashes(hashes, MaxHashes).asLeft
    else (new BloomParams(bits, hashes) {}).asRight

  /** 2048 bits, 4 hashes: the Ethereum-style ledger bloom (the original Bifrost size). */
  val Ledger2048: BloomParams = new BloomParams(2048, 4) {}
}

sealed trait BloomError extends Product with Serializable

object BloomError {
  final case class InvalidBits(actual: Int, minimum: Int, maximum: Int) extends BloomError
  final case class InvalidHashes(actual: Int, maximum: Int) extends BloomError
  final case class Mismatch(left: BloomParams, right: BloomParams) extends BloomError
  final case class ByteLength(expected: Int, actual: Long) extends BloomError
  case object InvalidFields extends BloomError
  case object InvalidShape extends BloomError

  /**
   * The wire view (bloom-errors.cddl), one exhaustive match: a mismatch's parameters by their bits and hash counts.
   */
  given WireProjection[BloomError, xyz.kd5ujc.models.bloom_errors.BloomError] = {
    case InvalidBits(actual, minimum, maximum) => xyz.kd5ujc.models.bloom_errors.BloomError.InvalidBits(actual, minimum, maximum)
    case InvalidHashes(actual, maximum)        => xyz.kd5ujc.models.bloom_errors.BloomError.InvalidHashes(actual, maximum)
    case Mismatch(left, right) =>
      xyz.kd5ujc.models.bloom_errors.BloomError.Mismatch(left.bits, left.hashes, right.bits, right.hashes)
    case ByteLength(expected, actual) => xyz.kd5ujc.models.bloom_errors.BloomError.ByteLength(expected, actual)
    case InvalidFields                => xyz.kd5ujc.models.bloom_errors.BloomError.InvalidFields
    case InvalidShape                 => xyz.kd5ujc.models.bloom_errors.BloomError.InvalidShape
  }
}

/**
 * A Bloom filter over byte strings. `contains` never gives a false negative; false positives occur at roughly
 * `(1 - e^(-k n / m))^k` for `n` items. Items are hashed once with a tagged hash; the `k` indices are
 * `h1 + i * h2 (mod m)` with `h2` odd, which for power-of-two `m` always differ.
 */
final case class BloomFilter[H] private (params: BloomParams, bits: BitVector) {

  private[bloom] def indices(item: ByteVector)(implicit H: Hasher[H]): List[Long] = indicesOf(BloomFilter.tagged[H].apply(item))

  /**
   * A value's indices: the tagged hash of its canonical encoding, streamed into the hash, as `add(Cbor.encode(v))`, so an
   * encoding past `Cbor.MaxEncodedBytes` is `TooLarge`, as `Cbor.encode` refuses it: before the tagged hash is built,
   * so nothing is hashed, not even the tag.
   */
  private def valueIndices(v: CanonicalValue)(implicit H: Hasher[H]): Either[Cbor.TooLarge, List[Long]] =
    Cbor.source(v).map(s => indicesOf(BloomFilter.tagged[H].of(s)))

  private def indicesOf(digest: Digest[H]): List[Long] = {
    val d = digest.bytes
    val h1 = d.take(8).toLong(signed = false)
    val h2 = d.drop(8).take(8).toLong(signed = false) | 1L
    val mask = params.bits.toLong - 1
    (0 until params.hashes).toList.map(i => (h1 + i.toLong * h2) & mask)
  }

  def add(item: ByteVector)(implicit H: Hasher[H]): BloomFilter[H] = setAll(indices(item))

  private def setAll(at: List[Long]): BloomFilter[H] = copy(bits = at.foldLeft(bits)((b, i) => b.set(i)))

  def addAll(items: Iterable[ByteVector])(implicit H: Hasher[H]): BloomFilter[H] = items.foldLeft(this)(_ `add` _)

  /** Adds a typed value by its canonical encoding, streamed into the hash: never built whole. */
  def addValue[A: Canonical](value: A)(implicit H: Hasher[H]): Either[CanonicalError | Cbor.TooLarge, BloomFilter[H]] =
    Canonical[A].canonical(value).flatMap(valueIndices).map(setAll)

  /** `false` means definitely absent; `true` means possibly present. */
  def contains(item: ByteVector)(implicit H: Hasher[H]): Boolean = indices(item).forall(bits.get)

  def containsValue[A: Canonical](value: A)(implicit H: Hasher[H]): Either[CanonicalError | Cbor.TooLarge, Boolean] =
    Canonical[A].canonical(value).flatMap(valueIndices).map(_.forall(bits.get))

  /** The filter of the union of both item sets. */
  def union(that: BloomFilter[H]): Either[BloomError, BloomFilter[H]] =
    Either.cond(params == that.params, copy(bits = bits | that.bits), BloomError.Mismatch(params, that.params))

  /**
   * The bitwise AND: it accepts every item both filters hold and only what both accept, but may accept more than the
   * filter built from the items both hold.
   */
  def intersect(that: BloomFilter[H]): Either[BloomError, BloomFilter[H]] =
    Either.cond(params == that.params, copy(bits = bits & that.bits), BloomError.Mismatch(params, that.params))

  def isEmpty: Boolean = bits.populationCount == 0L
  def setBits: Long = bits.populationCount

  /** Diagnostic only (floating point): the false-positive rate implied by the current fill, `(set / m)^k`. */
  def estimatedFalsePositiveRate: Double = math.pow(setBits.toDouble / params.bits.toDouble, params.hashes.toDouble)
}

object BloomFilter {

  private[kd5ujc] val Tag = "dilf4s/bloom/v1"
  private[kd5ujc] val Tags: List[String] = List(Tag)

  private[bloom] def tagged[H: Hasher]: TaggedHash[H] = TaggedHash[H](DomainTag.literal(Tag))

  def empty[H](params: BloomParams): BloomFilter[H] = new BloomFilter[H](params, BitVector.low(params.bits.toLong))

  def of[H: Hasher](params: BloomParams, items: Iterable[ByteVector]): BloomFilter[H] = empty[H](params).addAll(items)

  /** `{ "m": bits, "k": hashes, "b": filter bytes }`, bits MSB-first. */
  def encode[H](f: BloomFilter[H]): CanonicalValue =
    CanonicalValue.trustedMap(List("m" -> CInt(f.params.bits), "k" -> CInt(f.params.hashes), "b" -> CanonicalValue.bytes(f.bits.bytes)))

  def decode[H](v: CanonicalValue): Either[BloomError, BloomFilter[H]] =
    v match {
      case CMap(m) if m.size == 3 && List("m", "k", "b").forall(m.contains) =>
        (m.get("m"), m.get("k"), m.get("b")) match {
          case (Some(CInt(bits)), Some(CInt(k)), Some(CBytes(b))) if bits.isValidInt && k.isValidInt =>
            BloomParams(bits.toInt, k.toInt).flatMap { p =>
              // the byte count itself against m / 8 (m is a power of two of at least 64): `b.size * 8` overflows a Long
              Either.cond(
                b.size == p.bits.toLong / 8,
                new BloomFilter[H](p, b.bits),
                BloomError.ByteLength(p.bits / 8, b.size)
              )
            }
          case _ => BloomError.InvalidFields.asLeft
        }
      case _ => BloomError.InvalidShape.asLeft
    }
}
