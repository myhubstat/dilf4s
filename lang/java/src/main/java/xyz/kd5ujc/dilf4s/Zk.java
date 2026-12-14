package xyz.kd5ujc.dilf4s;

import static xyz.kd5ujc.dilf4s.error.HostType.*;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;

import xyz.kd5ujc.dilf4s.error.Groth16Error;
import xyz.kd5ujc.dilf4s.error.ZkError;
import xyz.kd5ujc.dilf4s.internal.Proofs;

/**
 * BN254 as the EVM precompiles define it (EIP-196, EIP-197; {@code docs/specs/zk.md} section 1) and SP1's Groth16
 * wrapper (section 2). G1 points are 64 bytes {@code x || y} ({@code (0, 0)} the identity), G2 points 128 bytes in
 * EIP-197 order, scalars 32 bytes; every point read is validated. This runs on the reference's pure engine: the native
 * one (gnark) is loaded only in an effect, so it is not reached here.
 *
 * <p>A Groth16 proof that does not verify is refused with its reason ({@code PairingCheckFailed}, {@code InvalidProof},
 * {@code Rejected}), as the reference's is.
 */
public final class Zk {
  private Zk() {}

  /** An SP1 Groth16 proof's length: a 4-byte selector, then 11 words. */
  public static final long SP1_PROOF_LENGTH = Proofs.Sp1ProofLength();

  /** The SP1 verifying key root the wrapper pins. */
  public static final BigInteger SP1_VK_ROOT = Proofs.Sp1VkRoot();

  /**
   * {@code left + right} in G1.
   *
   * @param left 64 bytes
   * @param right 64 bytes
   * @return the sum, or the refusal
   */
  public static Result<byte[], ZkError> add(byte[] left, byte[] right) {
    return Args.of(0, BYTES, left).and(1, BYTES, right)
      .then(ZkError.TypeMismatch::new, () -> Proofs.bn254Add(left, right));
  }

  /**
   * {@code scalar * point} in G1.
   *
   * @param point 64 bytes
   * @param scalar 32 bytes, big-endian
   * @return the product, or the refusal
   */
  public static Result<byte[], ZkError> mul(byte[] point, byte[] scalar) {
    return Args.of(0, BYTES, point).and(1, BYTES, scalar)
      .then(ZkError.TypeMismatch::new, () -> Proofs.bn254Mul(point, scalar));
  }

  /**
   * Whether the product of {@code e(g1, g2)} over the pairs is one; no pairs is true.
   *
   * @param pairs G1 (64 bytes) and G2 (128 bytes) points
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, ZkError> pairing(List<Map.Entry<byte[], byte[]>> pairs) {
    // the list read once, by the bridge: each pair and its points as they are taken, then every width
    return Args.of(0, ARRAY, pairs)
      .then(ZkError.TypeMismatch::new, () -> Proofs.bn254Pairing(pairs));
  }

  /**
   * SP1's Groth16 verification (v6): the program's verifying key and public values against the proof.
   *
   * @param programVKey 32 bytes
   * @param publicValues the public values
   * @param proof {@link #SP1_PROOF_LENGTH} bytes
   * @return {@link Verified}, or the refusal
   */
  public static Result<Verified, Groth16Error> sp1Verify(byte[] programVKey, byte[] publicValues, byte[] proof) {
    return Args.of(0, BYTES, programVKey).and(1, BYTES, publicValues).and(2, BYTES, proof)
      .then(Groth16Error.TypeMismatch::new, () -> Proofs.sp1Verify(programVKey, publicValues, proof));
  }

  /**
   * SP1's public values digest: {@code sha256(publicValues) mod 2^253}.
   *
   * @param publicValues the public values
   * @return the digest, or {@code TypeMismatch} for null
   */
  public static Result<BigInteger, Groth16Error> sp1PublicValuesHash(byte[] publicValues) {
    return Args.of(0, BYTES, publicValues)
      .then(Groth16Error.TypeMismatch::new, () -> Result.ok(Proofs.sp1HashPublicValues(publicValues)));
  }
}
