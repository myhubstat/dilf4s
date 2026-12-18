package xyz.kd5ujc.dilf4s;

import static xyz.kd5ujc.dilf4s.error.HostType.*;

import java.util.List;

import xyz.kd5ujc.dilf4s.error.CryptoError;
import xyz.kd5ujc.dilf4s.error.KeyError;
import xyz.kd5ujc.dilf4s.internal.Signatures;

/**
 * Ed25519-BIP32 (Cardano's extended keys) with Icarus root derivation: 64-byte signing keys {@code kL || kR}, Ed25519
 * verifying keys and signatures, and BIP-32-style child keys (hardened and soft).
 */
public final class Icarus {
  private Icarus() {}

  /**
   * Verification, as Ed25519's ZIP-215.
   *
   * @param verifyingKey 32 bytes
   * @param message the message
   * @param signature 64 bytes
   * @return whether it verifies, or the refusal
   */
  public static Result<Boolean, CryptoError> verify(byte[] verifyingKey, byte[] message, byte[] signature) {
    return Args.of(0, BYTES, verifyingKey).and(1, BYTES, message).and(2, BYTES, signature)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.icarusVerify(verifyingKey, message, signature));
  }

  /**
   * The deterministic signature of {@code message} under an extended signing key.
   *
   * @param signingKey 64 bytes
   * @param message the message
   * @return the signature, or the refusal
   */
  public static Result<byte[], CryptoError> sign(byte[] signingKey, byte[] message) {
    return Args.of(0, BYTES, signingKey).and(1, BYTES, message)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.icarusSign(signingKey, message));
  }

  /**
   * The verifying key of an extended signing key.
   *
   * @param signingKey 64 bytes
   * @return the verifying key, or the refusal
   */
  public static Result<byte[], CryptoError> publicKey(byte[] signingKey) {
    return Args.of(0, BYTES, signingKey)
      .then(CryptoError.TypeMismatch::new, () -> Signatures.icarusPublicKey(signingKey));
  }

  /**
   * The Icarus root key from its 96-byte secret, clamped. The secret is PBKDF2-HMAC-SHA512 with the passphrase (UTF-8)
   * as the password and the BIP-39 entropy as the salt, 4096 rounds, 96 bytes; compute it with any PBKDF2 (JCA's
   * {@code PBKDF2WithHmacSHA512} takes a {@code char[]} password, BouncyCastle's {@code PKCS5S2ParametersGenerator}
   * bytes), or derive the key from the entropy with {@link #fromEntropy}.
   *
   * @param secret 96 bytes
   * @return the root key, or {@code InvalidDerivation}
   */
  public static Result<Signing.ExtendedKey, KeyError> root(byte[] secret) {
    return Args.of(0, BYTES, secret)
      .then(KeyError.TypeMismatch::new, () -> Signatures.icarusRoot(secret));
  }

  /**
   * The Icarus root key from BIP-39 entropy: PBKDF2-HMAC-SHA512 with the passphrase (UTF-8) as the password and the
   * entropy as the salt, 4096 rounds, 96 bytes, then {@link #root}.
   *
   * @param entropy the BIP-39 entropy
   * @param passphrase the passphrase ({@code ""} for none)
   * @return the root key, or {@code InvalidPassphrase} for a passphrase holding a lone surrogate
   */
  public static Result<Signing.ExtendedKey, KeyError> fromEntropy(byte[] entropy, String passphrase) {
    return Args.of(0, BYTES, entropy).and(1, TEXT, passphrase)
      .then(KeyError.TypeMismatch::new, () -> Signatures.icarusFromEntropy(entropy, passphrase));
  }

  /**
   * The key at {@code path} below {@code root}.
   *
   * @param root the root (or any parent)
   * @param path the indices
   * @return the key, or the refusal
   */
  public static Result<Signing.ExtendedKey, KeyError> derive(Signing.ExtendedKey root, List<Signing.ChildIndex> path) {
    return Args.of(0, EXTENDED_KEY, root)
      .and(1, ARRAY, path)
      .parts(0, EXTENDED_KEY, () -> root.key() == null || root.chainCode() == null)
      // the list read once, by the bridge: each index as it is taken, then the root's key and each index
      .then(KeyError.TypeMismatch::new, () -> Signatures.icarusDerive(root, path));
  }
}
