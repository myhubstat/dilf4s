package xyz.kd5ujc.dilf4s;

import static xyz.kd5ujc.dilf4s.error.HostType.*;

import java.util.List;
import java.util.Map;

import xyz.kd5ujc.dilf4s.error.CryptoError;
import xyz.kd5ujc.dilf4s.internal.Signatures;

/**
 * BLS signatures over BLS12-381 on blst, from the loaded {@link Backends}: Ethereum's proof-of-possession profile, keys
 * in G1 (48 bytes) and signatures in G2 (96 bytes), with aggregation, proofs of possession and EIP-2333 keys.
 */
public final class Bls {
  private Bls() {}

  /**
   * Verification.
   *
   * @param backends the loaded backends
   * @param verifyingKey 48 bytes
   * @param message the message
   * @param signature 96 bytes
   * @return whether it verifies, or the refusal of a malformed key or signature
   */
  public static Result<Boolean, CryptoError> verify(Backends backends, byte[] verifyingKey, byte[] message, byte[] signature) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, verifyingKey).and(2, BYTES, message).and(3, BYTES, signature)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsVerify(backends.bls, verifyingKey, message, signature));
  }

  /**
   * The signature of {@code message}: deterministic.
   *
   * @param backends the loaded backends
   * @param signingKey 32 bytes
   * @param message the message
   * @return the signature, or the refusal
   */
  public static Result<byte[], CryptoError> sign(Backends backends, byte[] signingKey, byte[] message) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, signingKey).and(2, BYTES, message)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsSign(backends.bls, signingKey, message));
  }

  /**
   * The verifying key of {@code signingKey}.
   *
   * @param backends the loaded backends
   * @param signingKey 32 bytes
   * @return the key, or the refusal
   */
  public static Result<byte[], CryptoError> publicKey(Backends backends, byte[] signingKey) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, signingKey)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsPublicKey(backends.bls, signingKey));
  }

  /**
   * The key pair of a 32-byte seed.
   *
   * @param backends the loaded backends
   * @param seed 32 bytes
   * @return the pair, or the refusal
   */
  public static Result<Signing.KeyPair, CryptoError> fromSeed(Backends backends, byte[] seed) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, seed)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsFromSeed(backends.bls, seed));
  }

  /**
   * {@code verifyingKey}, if it is a key: a compressed G1 point in the subgroup, not the identity.
   *
   * @param backends the loaded backends
   * @param verifyingKey the key
   * @return a copy of the key, or the refusal
   */
  public static Result<byte[], CryptoError> checkVerifyingKey(Backends backends, byte[] verifyingKey) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, verifyingKey)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsCheckKey(backends.bls, verifyingKey));
  }

  /**
   * The aggregate of {@code signatures}.
   *
   * @param backends the loaded backends
   * @param signatures 96 bytes each
   * @return the aggregate, or the refusal
   */
  public static Result<byte[], CryptoError> aggregate(Backends backends, List<byte[]> signatures) {
    // the list read once, by the bridge: each element as it is taken, then each signature
    return Args.of(0, BACKENDS, backends).and(1, ARRAY, signatures)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsAggregate(backends.bls, signatures));
  }

  /**
   * Whether {@code signature} signs {@code message} by every key (fast aggregate verification). The keys must carry
   * proofs of possession, checked by whoever admitted them: without that, a rogue key can forge an aggregate.
   *
   * @param backends the loaded backends
   * @param verifyingKeys the keys
   * @param message the message
   * @param signature the aggregate signature
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, CryptoError> fastAggregateVerify(Backends backends, List<byte[]> verifyingKeys, byte[] message, byte[] signature) {
    return Args.of(0, BACKENDS, backends)
      .and(1, ARRAY, verifyingKeys)
      .and(2, BYTES, message)
      .and(3, BYTES, signature)
      // the list read once, by the bridge: each element as it is taken, then every width, then the copies
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsFastAggregateVerify(backends.bls, verifyingKeys, message, signature));
  }

  /**
   * Whether {@code signature} aggregates a signature of each message by its key.
   *
   * @param backends the loaded backends
   * @param pairs keys and their messages
   * @param signature the aggregate signature
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, CryptoError> aggregateVerify(Backends backends, List<Map.Entry<byte[], byte[]>> pairs, byte[] signature) {
    // the list read once, by the bridge: each entry, its key and its message as they are taken, then every width, then
    // the copies
    return Args.of(0, BACKENDS, backends).and(1, ARRAY, pairs).and(2, BYTES, signature)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsAggregateVerify(backends.bls, pairs, signature));
  }

  /**
   * The proof of possession of {@code signingKey}.
   *
   * @param backends the loaded backends
   * @param signingKey 32 bytes
   * @return the proof, or the refusal
   */
  public static Result<byte[], CryptoError> popProve(Backends backends, byte[] signingKey) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, signingKey)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsPopProve(backends.bls, signingKey));
  }

  /**
   * Whether {@code proof} is the proof of possession of {@code verifyingKey}.
   *
   * @param backends the loaded backends
   * @param verifyingKey 48 bytes
   * @param proof 96 bytes
   * @return the verdict, or the refusal
   */
  public static Result<Boolean, CryptoError> popVerify(Backends backends, byte[] verifyingKey, byte[] proof) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, verifyingKey).and(2, BYTES, proof)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsPopVerify(backends.bls, verifyingKey, proof));
  }

  /**
   * EIP-2333's master key of {@code seed} (at least 32 bytes).
   *
   * @param backends the loaded backends
   * @param seed the seed
   * @return the signing key, or the refusal
   */
  public static Result<byte[], CryptoError> eip2333Master(Backends backends, byte[] seed) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, seed)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsEip2333Master(backends.bls, seed));
  }

  /**
   * EIP-2333's child of {@code parent} at {@code index} (below 2^32).
   *
   * @param backends the loaded backends
   * @param parent the parent signing key
   * @param index the index
   * @return the signing key, or the refusal
   */
  public static Result<byte[], CryptoError> eip2333Child(Backends backends, byte[] parent, long index) {
    return Args.of(0, BACKENDS, backends).and(1, BYTES, parent)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.blsEip2333Child(backends.bls, parent, index));
  }
}
