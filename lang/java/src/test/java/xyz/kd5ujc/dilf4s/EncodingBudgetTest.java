package xyz.kd5ujc.dilf4s;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static xyz.kd5ujc.dilf4s.V.*;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.IntFunction;

import org.junit.jupiter.api.Test;

import xyz.kd5ujc.dilf4s.error.MerkleError;

/**
 * The typed encoders' weight budget (canonical-encoding.md section 2) through the binding: a model a caller builds is
 * charged as Scala's encoder builds it, so a proof heavier than the default budget, 2^24, is its family's
 * {@code TooLarge} with that limit, as Rust's {@code a_proof_is_refused_past_the_budget_by_its_whole_weight} pins it.
 */
final class EncodingBudgetTest {

  private static final Hashing.Algorithm SHA256 = Hashing.Algorithm.SHA_256;

  private static final long BUDGET = 16777216L;

  private static List<byte[]> path(int n) {
    final byte[] digest = new byte[32];
    Arrays.fill(digest, (byte) 1);
    return Collections.nCopies(n, digest);
  }

  private static Result<Long, MerkleError> weight(Result<Value, MerkleError> encoded) {
    return encoded.map(Value::weight);
  }

  @Test
  void aMerkleProofIsRefusedPastTheBudgetByItsWholeWeight() {
    final IntFunction<Result<Long, MerkleError>> inclusion = n -> weight(Merkle.encode(SHA256, new Merkle.InclusionProof(0, 1, path(n))));
    final IntFunction<Result<Long, MerkleError>> consistency =
      n -> weight(Merkle.encode(SHA256, new Merkle.ConsistencyProof(1, 2, path(n))));
    final MerkleError over = new MerkleError.TooLarge(BUDGET);
    // a record of three fields: its node, its keys, two one-node integers and the path's array node
    final long inclusionShell = ok(inclusion.apply(0), "an empty inclusion proof");
    final long consistencyShell = ok(consistency.apply(0), "an empty consistency proof");
    // a digest weighs 33: its node and its 32 bytes
    final int inclusionLongest = (int) ((BUDGET - inclusionShell) / 33);
    final int consistencyLongest = (int) ((BUDGET - consistencyShell) / 33);
    assertAll(
      () -> assertEquals(20L, inclusionShell, "an inclusion proof's record without its path"),
      () -> assertEquals(17L, consistencyShell, "a consistency proof's record without its path"),
      () -> assertEquals(508_399, inclusionLongest, "the longest inclusion path that fits"),
      () -> assertEquals(508_399, consistencyLongest, "the longest consistency path that fits"),
      () -> assertEquals(16_777_187L, ok(inclusion.apply(inclusionLongest), "the longest inclusion path"), "it encodes, weighed exactly"),
      () -> assertEquals(16_777_184L, ok(consistency.apply(consistencyLongest), "the longest consistency path"), "it encodes, weighed exactly"),
      // the path alone fits (508,400 digests weigh 16,777,201 with their array); the record's weight is counted with it
      () -> assertEquals(over, err(inclusion.apply(inclusionLongest + 1), "one more inclusion digest")),
      () -> assertEquals(over, err(consistency.apply(consistencyLongest + 1), "one more consistency digest"))
    );
  }
}
