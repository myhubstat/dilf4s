package xyz.kd5ujc.crypto.vrf

import xyz.kd5ujc.crypto.signing.Ed25519
import xyz.kd5ujc.test.fixture

import scodec.bits.{ByteVector, hex}
import weaver.SimpleIOSuite

/**
 * Every suite's prover refuses a nonce reducing to zero mod L as [[VrfError.ZeroNonce]], before anything is multiplied
 * by it: its proof's `s` would be `c x`, and `c` is in the proof, so the proof would give the secret scalar away. No
 * input is known to reach it, so the nonce's hash is replaced through the provers' seam.
 */
object VrfZeroNonceSuite extends SimpleIOSuite {

  private val seed: ByteVector = ByteVector.fill(32)(0x5a)
  private val alpha: ByteVector = hex"7a65726f2d6e6f6e6365"

  /** L, the group order, little-endian in 32 bytes. */
  private val l: ByteVector = hex"edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"

  private val zero: Vrf.NonceHash = _ => ByteVector.low(64).toArray
  private val order: Vrf.NonceHash = _ => (l ++ ByteVector.low(32)).toArray
  private val one: Vrf.NonceHash = _ => (ByteVector(1) ++ ByteVector.low(63)).toArray

  private def refusesOnlyZero[S](name: String, honest: Vrf[S], withNonce: Vrf.NonceHash => Vrf[S]): Unit =
    pureTest(s"$name: a nonce reducing to zero mod L is refused as ZeroNonce; a nonce of one proves and verifies") {
      val pair = Vrf.fromSeed[S](seed)(using honest).fixture
      val byOne = withNonce(one).prove(pair.signing, alpha)
      expect
        .same(Left(VrfError.ZeroNonce), withNonce(zero).prove(pair.signing, alpha))
        .and(expect.same(Left(VrfError.ZeroNonce), withNonce(order).prove(pair.signing, alpha)))
        .and(expect(byOne.isRight, "a nonce of one proves"))
        .and(expect.same(byOne.map(_._2), byOne.flatMap { case (proof, _) => honest.verify(pair.verifying, alpha, proof) }))
        .and(expect.same(honest.prove(pair.signing, alpha), withNonce(Ed25519.sha512).prove(pair.signing, alpha)))
    }

  refusesOnlyZero("TAI", Vrf.tai, Vrf.taiNonce)
  refusesOnlyZero("ELL2", Vrf.ell2, Vrf.ell2Nonce)
  refusesOnlyZero("draft-03", Vrf.draft03, Vrf.draft03Nonce)
}
