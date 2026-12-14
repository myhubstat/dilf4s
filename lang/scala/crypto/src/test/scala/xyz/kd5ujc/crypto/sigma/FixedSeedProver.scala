package xyz.kd5ujc.crypto.sigma

import scodec.bits.ByteVector

/**
 * The fixed-seed prover ([[SigmaProver.proveWith]]) for other modules' vector generators: `seed` stands in for the 32
 * bytes [[SigmaProver.prove]] draws, so a generator's proofs regenerate identically. Test scope only: a production
 * proof draws its seed.
 */
object FixedSeedProver {

  def prove(prop: SigmaProp, secrets: Vector[BigInt], message: ByteVector, seed: ByteVector): Either[SigmaProver.Error, ByteVector] =
    SigmaProver.proveWith(prop, secrets, message, seed)
}
