package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.management.ThreadMXBean;
import java.lang.management.ManagementFactory;
import java.util.OptionalLong;

import org.junit.jupiter.api.Test;

import xyz.kd5ujc.dilf4s.error.CryptoError;
import xyz.kd5ujc.dilf4s.error.HostType;
import xyz.kd5ujc.dilf4s.error.SchemaReason;

final class EcrecoverErrorTest {

  @Test
  void nativeFailuresRetainTheirProtocolCategory() {
    final CryptoError empty = V.err(Ecrecover.address(new byte[0]), "invalid public key");
    assertEquals(new CryptoError.InvalidKey(new CryptoError.KeyReason.Recovery(
      new CryptoError.RecoveryError.InvalidPublicKey(new CryptoError.KeyFault.Length(0)))), empty);
    assertEquals("not a secp256k1 public key", ((CryptoError.InvalidKey) empty).message());
    final byte[] tagged = new byte[33];
    tagged[0] = 5;
    assertEquals(new CryptoError.InvalidKey(new CryptoError.KeyReason.Recovery(
      new CryptoError.RecoveryError.InvalidPublicKey(new CryptoError.KeyFault.Prefix(5, 33)))),
      V.err(Ecrecover.address(tagged), "wrong prefix"));
    final byte[] offCurve = new byte[33];
    offCurve[0] = 2;
    offCurve[32] = 5;
    final CryptoError notOnCurve = V.err(Ecrecover.address(offCurve), "off the curve");
    final boolean keptCause = notOnCurve instanceof CryptoError.InvalidKey k
      && k.reason() instanceof CryptoError.KeyReason.Recovery r
      && r.cause() instanceof CryptoError.RecoveryError.InvalidPublicKey p
      && p.fault() instanceof CryptoError.KeyFault.NotOnCurve n
      && n.cause() != null;
    assertEquals(true, keptCause, "an off-curve key keeps the decoder's exception: " + notOnCurve);
    final CryptoError digest = V.err(Ecrecover.recover(new byte[31], new byte[65]), "short digest");
    assertEquals(new CryptoError.InvalidEncoding(CryptoError.Subject.Input.ECRECOVER_DIGEST,
      new CryptoError.EncodingReason.Recovery(new CryptoError.RecoveryError.DigestLength(31))), digest);
    assertEquals("the digest is 32 bytes, got 31", ((CryptoError.InvalidEncoding) digest).message());
    final CryptoError shortSignature = V.err(Ecrecover.recover(new byte[32], new byte[64]), "short signature");
    assertEquals(new CryptoError.InvalidEncoding(CryptoError.Subject.Input.ECRECOVER_SIGNATURE,
      new CryptoError.EncodingReason.Recovery(new CryptoError.RecoveryError.SignatureLength(64))), shortSignature);
    assertEquals("a signature is 65 bytes (r ‖ s ‖ v), got 64", ((CryptoError.InvalidEncoding) shortSignature).message());
    final byte[] signature = new byte[65];
    signature[64] = 2;
    final CryptoError recoveryId = V.err(Ecrecover.recover(new byte[32], signature), "invalid recovery ID");
    assertEquals(new CryptoError.InvalidEncoding(CryptoError.Subject.Input.ECRECOVER_SIGNATURE,
      new CryptoError.EncodingReason.Recovery(new CryptoError.RecoveryError.InvalidRecoveryId(2))), recoveryId);
    assertEquals("ecrecover signature", ((CryptoError.InvalidEncoding) recoveryId).what());
    assertEquals("v is 27 or 28 (or 0 or 1), got 2", ((CryptoError.InvalidEncoding) recoveryId).message());
  }

  /** Every argument's type before any width (conformance.md section 5): a short digest with a null signature. */
  @Test
  void everyArgumentsTypeComesBeforeAnyWidth() {
    assertEquals(
      new CryptoError.TypeMismatch(new SchemaReason.ArgumentType(HostType.BYTES, 1, OptionalLong.empty())),
      V.err(Ecrecover.recover(new byte[31], null), "a short digest and no signature"));
  }

  /**
   * A width is measured on the caller's array before it is copied: refusing a 64 MiB digest, signature or key
   * allocates nothing in proportion to it.
   */
  @Test
  void aWidthIsMeasuredBeforeTheArrayIsCopied() {
    final byte[] wide = new byte[64 << 20];
    final long[] spent = {
      allocated(() -> assertEquals(new CryptoError.InvalidEncoding(CryptoError.Subject.Input.ECRECOVER_DIGEST,
        new CryptoError.EncodingReason.Recovery(new CryptoError.RecoveryError.DigestLength(wide.length))),
        V.err(Ecrecover.recover(wide, wide), "a wide digest"))),
      allocated(() -> assertEquals(new CryptoError.InvalidEncoding(CryptoError.Subject.Input.ECRECOVER_SIGNATURE,
        new CryptoError.EncodingReason.Recovery(new CryptoError.RecoveryError.SignatureLength(wide.length))),
        V.err(Ecrecover.recover(new byte[32], wide), "a wide signature"))),
      allocated(() -> assertEquals(new CryptoError.InvalidKey(new CryptoError.KeyReason.Recovery(
        new CryptoError.RecoveryError.InvalidPublicKey(new CryptoError.KeyFault.Length(wide.length)))),
        V.err(Ecrecover.address(wide), "a wide key"))),
    };
    for (final long bytes : spent) {
      assertTrue(bytes < wide.length / 4, "a refusal allocated " + bytes + " bytes");
    }
  }

  /** The bytes this thread allocates running {@code f} (the JDK's supported management API). */
  private static long allocated(final Runnable f) {
    final ThreadMXBean mx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
    final long before = mx.getCurrentThreadAllocatedBytes();
    f.run();
    return mx.getCurrentThreadAllocatedBytes() - before;
  }
}
